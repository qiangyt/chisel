package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/jpillora/chisel/share/cio"
	"github.com/jpillora/chisel/share/cnet"
	"github.com/jpillora/chisel/share/dialpolicy"
	"github.com/jpillora/chisel/share/settings"
	"github.com/jpillora/sizestr"
	"golang.org/x/crypto/ssh"
)

func (t *Tunnel) handleSSHRequests(reqs <-chan *ssh.Request) {
	for r := range reqs {
		switch r.Type {
		case "ping":
			r.Reply(true, []byte("pong"))
		default:
			t.Debugf("Unknown request: %s", r.Type)
		}
	}
}

func (t *Tunnel) handleSSHChannels(ctx context.Context, chans <-chan ssh.NewChannel) {
	for ch := range chans {
		go t.handleSSHChannel(ctx, ch)
	}
}

func (t *Tunnel) handleSSHChannel(ctx context.Context, ch ssh.NewChannel) {
	if !t.Config.Outbound {
		t.Debugf("Denied outbound connection")
		ch.Reject(ssh.Prohibited, "Denied outbound connection")
		return
	}
	remote := string(ch.ExtraData())
	//extract protocol
	hostPort, proto := settings.L4Proto(remote)
	udp := proto == "udp"
	socks := hostPort == "socks"
	if socks && t.socksServer == nil {
		t.Debugf("Denied socks request, please enable socks")
		ch.Reject(ssh.Prohibited, "SOCKS5 is not enabled")
		return
	}
	//check ACL against the actual requested destination
	//(socks channels are checked against the well-known token "socks")
	if t.Config.ACL != nil && !t.Config.ACL(hostPort) {
		//info-level: post-1.12 the most likely cause is an authfile
		//missing a "socks" grant, and operators need to see that
		//without -v
		t.Infof("Denied connection to %s (ACL)", hostPort)
		ch.Reject(ssh.Prohibited, "access denied")
		return
	}
	//dial policy: plan the target before accepting the channel. TCP
	//denials reject before Accept. UDP denials instead Accept and discard
	//datagrams without resolving or dialing: the server's UDP outbound
	//loop treats OpenChannel rejection as fatal to the whole SSH session.
	//Socks channels are planned differently: their CONNECT target is only
	//known after the SOCKS handshake, so the policy lives in a per-channel
	//SOCKS server (see the socks branch below), not in this pre-accept plan
	var plan *dialpolicy.Plan
	policy := t.Config.DialPolicy
	if policy != nil && !socks {
		p, err := policy.Plan(ctx, hostPort)
		if err != nil {
			t.Infof("Denied connection to %s (dial policy)", dialpolicy.SafeTarget(hostPort))
			if !udp {
				ch.Reject(ssh.Prohibited, "access denied")
				return
			}
			// UDP: keep plan nil. The accepted handler below only decodes
			// and discards packets, so the denied target sees zero contact
			// while the server's control session and other remotes stay up.
		} else {
			plan = p
		}
	}
	//tcp: dial the target before accepting the channel, so dial
	//failures propagate to the inbound side instead of presenting
	//a successful connection to a dead target
	var dst net.Conn
	if !socks && !udp {
		var c net.Conn
		var err error
		if policy != nil {
			//dial only the plan's vetted literal IPs, never the
			//original hostname again (no rebinding between check and dial)
			c, err = policy.DialPlan(ctx, "tcp", plan)
		} else {
			d := net.Dialer{Timeout: settings.EnvDuration("DIAL_TIMEOUT", 30*time.Second)}
			c, err = d.DialContext(ctx, "tcp", hostPort)
		}
		if err != nil {
			if policy != nil {
				//policy mode: hostPort is server-controlled and can embed
				//credentials the server learned during auth — render it
				//non-reversibly in logs (design §6 4.8)
				t.Debugf("Failed to dial %s: %s", dialpolicy.SafeTarget(hostPort), err)
			} else {
				t.Debugf("Failed to dial %s: %s", hostPort, err)
			}
			ch.Reject(ssh.ConnectionFailed, err.Error())
			return
		}
		dst = c
	}
	sshChan, reqs, err := ch.Accept()
	if err != nil {
		t.Debugf("Failed to accept stream: %s", err)
		if dst != nil {
			dst.Close()
		}
		return
	}
	stream := io.ReadWriteCloser(sshChan)
	defer stream.Close()
	go ssh.DiscardRequests(reqs)
	l := t.Logger.Fork("conn#%d", t.connStats.New())
	//ready to handle
	t.connStats.Open()
	l.Debugf("Open %s", t.connStats.String())
	if socks {
		if policy != nil {
			//per-channel policy server: this channel's SOCKS request is
			//planned against the whitelist with this channel's context —
			//the upstream singleton has neither per-channel context nor
			//policy hooks. NewSOCKSServer cannot fail (socks5.New only
			//fills in defaults), hence no error return to handle
			err = policy.NewSOCKSServer(ctx).ServeConn(cnet.NewRWCConn(stream))
		} else {
			err = t.handleSocks(stream)
		}
	} else if udp {
		err = t.handleUDP(ctx, l, stream, hostPort, policy, plan)
	} else {
		err = t.handleTCP(l, stream, dst)
	}
	t.connStats.Close()
	errmsg := ""
	if err != nil && !strings.HasSuffix(err.Error(), "EOF") {
		errText := err.Error()
		if policy != nil {
			//policy mode: the error can embed the server-controlled target
			//(e.g. go-socks5's "blocked by rules" text) — keep it to a single
			//line; credential content is dropped by the logger's redaction
			//(design §6 4.8)
			errText = dialpolicy.EscapeTarget(errText)
		}
		errmsg = fmt.Sprintf(" (error %s)", errText)
	}
	l.Debugf("Close %s%s", t.connStats.String(), errmsg)
}

func (t *Tunnel) handleSocks(src io.ReadWriteCloser) error {
	return t.socksServer.ServeConn(cnet.NewRWCConn(src))
}

func (t *Tunnel) handleTCP(l *cio.Logger, src io.ReadWriteCloser, dst net.Conn) error {
	s, r := cio.Pipe(src, dst)
	l.Debugf("sent %s received %s", sizestr.ToString(s), sizestr.ToString(r))
	return nil
}
