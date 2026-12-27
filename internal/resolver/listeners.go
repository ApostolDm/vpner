package resolver

import (
	"context"
	"strconv"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/miekg/dns"
)

// A shutdown before miekg/dns marks a socket started silently leaves the
// listener running. Wait for an actual bind (or its error) before proceeding.
func startListener(server *dns.Server) (<-chan error, error) {
	ready := make(chan struct{})
	server.NotifyStartedFunc = func() { close(ready) }
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case <-ready:
		return done, nil
	case err := <-done:
		return nil, err
	}
}

func (s *Server) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		s.handleDNSRequest(ctx, w, req)
	})
	addr := s.config.Listen
	if addr == "" {
		addr = ":" + strconv.Itoa(s.config.Port)
	}
	s.udpServer = &dns.Server{Addr: addr, Net: "udp", Handler: handler, UDPSize: 1232}
	udpDone, err := startListener(s.udpServer)
	if err != nil {
		return err
	}
	// Reuse the bound port even if the caller requested an ephemeral port.
	addr = s.udpServer.PacketConn.LocalAddr().String()
	s.tcpServer = &dns.Server{Addr: addr, Net: "tcp", Handler: handler}
	tcpDone, err := startListener(s.tcpServer)
	if err != nil {
		logx.Warnf("TCP DNS unavailable on %s: %v", addr, err)
	}
	if s.notifyStarted != nil {
		s.notifyStarted()
	}

	// UDP is required. TCP failure alone still allows datagram service.
	for {
		select {
		case <-ctx.Done():
			err = nil
		case err = <-udpDone:
			udpDone = nil
		case tcpErr := <-tcpDone:
			logx.Warnf("TCP DNS server exited: %v", tcpErr)
			tcpDone = nil
			continue
		}
		break
	}

	// Cancel outstanding upstream requests before draining the handlers.
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 4*time.Second)
	defer stop()
	if tcpDone != nil {
		if err := s.tcpServer.ShutdownContext(shutdown); err != nil {
			logx.Warnf("TCP DNS shutdown: %v", err)
		}
	}
	if udpDone != nil {
		if err := s.udpServer.ShutdownContext(shutdown); err != nil {
			logx.Warnf("UDP DNS shutdown: %v", err)
		}
	}
	return err
}

func (s *Server) SetNotifyStartedFunc(fn func()) {
	s.notifyStarted = fn
}
