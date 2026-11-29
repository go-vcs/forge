// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

// Package gitssh serves git clone and fetch (protocol v2, git-upload-pack) and
// push (git-receive-pack, through package gitpush) over SSH, in process, with
// golang.org/x/crypto/ssh. A client signs in with a public key a user
// registered through the admin API; the only things it can do afterwards are
// run git-upload-pack on a repository it may read and git-receive-pack on one
// it may push to. There is no
// shell, no pty, no subsystem, no forwarding of any kind, no other channel.
package gitssh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/go-vcs/forge/internal/adminsrv"
	"github.com/go-vcs/forge/internal/gitpush"
	"github.com/go-vcs/forge/internal/gitrepo"
)

// Authenticator maps a key fingerprint to the account that registered it.
type Authenticator interface {
	AuthenticateSSHKey(ctx context.Context, fingerprint string) (login string, err error)
}

// Bounds on one connection.
const (
	MaxAuthTries     = 3
	MaxPreExec       = 16 // channel requests tolerated before the exec
	MaxEnvValueLen   = 256
	DefaultHandshake = 10 * time.Second
	DefaultIdle      = 30 * time.Second // from the session channel to its exec
)

// Server is the SSH git server.
type Server struct {
	Auth  Authenticator
	Repos *gitrepo.Service
	// Push serves git-receive-pack; nil refuses every push.
	Push     *gitpush.Pusher
	Sessions *gitrepo.Limiter // keyed by account; Total and PerKey caps
	HostKey  ssh.Signer
	Log      *slog.Logger

	// RequestTimeout bounds one whole git session (0: gitrepo's default).
	RequestTimeout time.Duration
	// Handshake bounds the SSH handshake and authentication (0: 10 s).
	Handshake time.Duration
	// Idle bounds the wait for the exec once a session channel is open (0: 30 s).
	Idle time.Duration
	// MaxConns and MaxConnsPerHost cap open TCP connections (0: the admin
	// listener's caps).
	MaxConns, MaxConnsPerHost int
	// MaxLifetime ends a connection however active it is (0: 1 hour): an account
	// disabled, a key revoked or a collaborator removed is never served for
	// longer than this by a connection that authenticated before.
	MaxLifetime time.Duration

	mu    sync.Mutex
	conns map[*sshConn]struct{}
}

// DefaultMaxLifetime is the longest an SSH connection lives.
const DefaultMaxLifetime = time.Hour

type sshConn struct {
	login string
	conn  ssh.Conn
	// cancel ends the connection's context, and with it the sessions' git processes.
	cancel context.CancelFunc
}

// Disconnect closes every live connection of login. DisableUser calls it (see
// store.Store.OnUserDisabled), so a disabled account's sessions end with it.
func (s *Server) Disconnect(login string) {
	s.mu.Lock()
	var victims []*sshConn
	for c := range s.conns {
		if c.login == login {
			victims = append(victims, c)
		}
	}
	s.mu.Unlock()
	for _, c := range victims {
		c.cancel()
		c.conn.Close()
	}
}

func (s *Server) track(c *sshConn) (untrack func()) {
	s.mu.Lock()
	if s.conns == nil {
		s.conns = map[*sshConn]struct{}{}
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return func() { s.mu.Lock(); delete(s.conns, c); s.mu.Unlock() }
}

func (s *Server) config(ctx context.Context) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  MaxAuthTries,
		ServerVersion: "SSH-2.0-govcs-forge",
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			login, err := s.Auth.AuthenticateSSHKey(ctx, ssh.FingerprintSHA256(key))
			if err != nil {
				// The reason (unknown key, disabled user, policy) stays in the
				// server: the client learns only that the key was not accepted.
				s.Log.Debug("ssh key refused", "remote", c.RemoteAddr().String(), "err", err)
				return nil, errors.New("key not accepted")
			}
			return &ssh.Permissions{Extensions: map[string]string{"login": login}}, nil
		},
	}
	cfg.AddHostKey(s.HostKey)
	return cfg
}

// Serve accepts connections on ln until ctx ends or ln fails.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	maxConns, perHost := s.MaxConns, s.MaxConnsPerHost
	if maxConns == 0 {
		maxConns = adminsrv.MaxConns
	}
	if perHost == 0 {
		perHost = adminsrv.MaxConnsPerHost
	}
	ln = adminsrv.LimitListener(ln, maxConns, perHost)
	cfg := s.config(ctx)
	go func() { <-ctx.Done(); ln.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handle(ctx, cfg, c)
		}()
	}
}

func (s *Server) handle(ctx context.Context, cfg *ssh.ServerConfig, nc net.Conn) {
	defer nc.Close()
	hs := s.Handshake
	if hs <= 0 {
		hs = DefaultHandshake
	}
	nc.SetDeadline(time.Now().Add(hs))
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	nc.SetDeadline(time.Time{})
	defer conn.Close()
	// The connection's own context ends with the server, with the connection's
	// lifetime and with Disconnect: every session, and the git processes it runs,
	// end with it, not only the transport.
	ctx, endConn := context.WithCancel(ctx)
	defer endConn()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	login := conn.Permissions.Extensions["login"]
	defer s.track(&sshConn{login: login, conn: conn, cancel: endConn})()
	life := s.MaxLifetime
	if life <= 0 {
		life = DefaultMaxLifetime
	}
	lt := time.AfterFunc(life, endConn)
	defer lt.Stop()
	go ssh.DiscardRequests(reqs) // global requests, port forwarding among them: all refused

	var active sync.Mutex // one session channel at a time per connection
	var wg sync.WaitGroup
	defer wg.Wait()
	for nch := range chans {
		if nch.ChannelType() != "session" {
			nch.Reject(ssh.UnknownChannelType, "only session channels are accepted")
			continue
		}
		if !active.TryLock() {
			nch.Reject(ssh.ResourceShortage, "one session at a time")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			active.Unlock()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer active.Unlock()
			s.session(ctx, login, ch, creqs)
		}()
	}
}

// reply answers a channel request when it asked for an answer.
func reply(r *ssh.Request, ok bool) {
	if r.WantReply {
		r.Reply(ok, nil)
	}
}

func (s *Server) session(ctx context.Context, login string, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	idle := s.Idle
	if idle <= 0 {
		idle = DefaultIdle
	}
	timer := time.AfterFunc(idle, func() { ch.Close() })
	defer timer.Stop()

	var v2 bool
	for n := 0; ; n++ {
		var r *ssh.Request
		select {
		case r = <-reqs:
		case <-ctx.Done():
			return
		}
		if r == nil || n >= MaxPreExec {
			return
		}
		switch r.Type {
		case "env":
			var e struct{ Name, Value string }
			ok := ssh.Unmarshal(r.Payload, &e) == nil && e.Name == "GIT_PROTOCOL" && len(e.Value) <= MaxEnvValueLen
			if ok {
				v2 = wantsV2(e.Value)
			}
			reply(r, ok)
		case "exec":
			var e struct{ Command string }
			if ssh.Unmarshal(r.Payload, &e) != nil {
				reply(r, false)
				return
			}
			reply(r, true)
			timer.Stop()
			s.run(ctx, login, e.Command, v2, ch)
			return
		default: // pty-req, shell, subsystem, x11-req, auth-agent-req@openssh.com, window-change, signal...
			reply(r, false)
		}
	}
}

func exit(ch ssh.Channel, status uint32) {
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
}

func fail(ch ssh.Channel, format string, a ...any) {
	fmt.Fprintf(ch.Stderr(), "forge: "+format+"\n", a...)
	exit(ch, 1)
}

// runPush serves git-receive-pack: the push engine decides, in process, and
// reports refusals to the client in the protocol's own report-status.
func (s *Server) runPush(ctx context.Context, login string, name gitrepo.Name, ch ssh.Channel) {
	if s.Push == nil {
		fail(ch, "%v", ErrPush)
		return
	}
	release, err := s.Sessions.Acquire(login)
	if err != nil {
		fail(ch, "%v: try again later", err)
		return
	}
	defer release()
	ctx, cancel := gitrepo.WithTimeout(ctx, s.RequestTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ch.Close() })
	defer stop()
	switch err := s.Push.Serve(ctx, name, login, ch, ch); {
	case err == nil:
		exit(ch, 0)
	case errors.Is(err, gitrepo.ErrNotFound):
		fail(ch, "%v: %s", err, name)
	case errors.Is(err, gitpush.ErrDenied):
		fail(ch, "%v", err)
	default:
		s.Log.Info("git push ended", "login", login, "repo", name.String(), "err", err)
		if ctx.Err() == nil {
			var pe *gitpush.ProtocolError
			if errors.As(err, &pe) {
				fail(ch, "%v", err)
			} else {
				fail(ch, "push failed")
			}
		}
	}
}

func (s *Server) run(ctx context.Context, login, command string, v2 bool, ch ssh.Channel) {
	name, err := ParseExec(command)
	if err != nil {
		fail(ch, "%v", err)
		return
	}
	if ExecService(command) == servReceive {
		s.runPush(ctx, login, name, ch)
		return
	}
	if !v2 {
		fail(ch, "git protocol version 2 is required (git 2.26 or later; set GIT_PROTOCOL=version=2)")
		return
	}
	srv, err := s.Repos.Open(name, login)
	if err != nil {
		fail(ch, "%v: %s", err, name)
		return
	}
	release, err := s.Sessions.Acquire(login)
	if err != nil {
		fail(ch, "%v: try again later", err)
		return
	}
	defer release()
	ctx, cancel := gitrepo.WithTimeout(ctx, s.RequestTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ch.Close() }) // unblocks a read or write on a stalled client
	defer stop()
	if err := srv.Serve(ctx, ch, ch); err != nil {
		s.Log.Info("git session ended", "login", login, "repo", name.String(), "err", err)
		if ctx.Err() == nil {
			exit(ch, 1)
		}
		return
	}
	exit(ch, 0)
}
