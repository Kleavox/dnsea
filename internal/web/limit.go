package web

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	failuresAllowed = 10
	failureWindow   = 15 * time.Minute
	adminCodes      = "admin codes"
)

func (s *Server) trusted(address netip.Addr) bool {
	return slices.ContainsFunc(s.Trusted, func(prefix netip.Prefix) bool { return prefix.Contains(address.Unmap()) })
}

func grouped(address netip.Addr) string {
	address = address.Unmap()
	if address.Is6() {
		return netip.PrefixFrom(address, 64).Masked().String()
	}
	return address.String()
}

func (s *Server) address(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if !s.trusted(peer) {
		return grouped(peer)
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if !s.trusted(hop) {
			return grouped(hop)
		}
	}
	return grouped(peer)
}

func (s *Server) recent(key string) []time.Time {
	since := s.Now().Add(-failureWindow)
	kept := slices.DeleteFunc(s.failures[key], func(at time.Time) bool { return at.Before(since) })
	if len(kept) == 0 {
		delete(s.failures, key)
	} else {
		s.failures[key] = kept
	}
	return kept
}

func (s *Server) over(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.recent(key)) >= failuresAllowed
}

func (s *Server) count(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[key] = append(s.recent(key), s.Now())
}

func (s *Server) blocked(r *http.Request) bool {
	return s.over(s.address(r))
}

func (s *Server) codesBlocked(r *http.Request) bool {
	return s.blocked(r) || s.over(adminCodes)
}

func (s *Server) failed(r *http.Request) {
	s.count(s.address(r))
}

func (s *Server) tryPassword(r *http.Request, right func() bool) error {
	address := s.address(r)
	s.mu.Lock()
	kept := s.recent(address)
	if len(kept) >= failuresAllowed {
		s.mu.Unlock()
		return errBlocked
	}
	at := s.Now()
	s.failures[address] = append(kept, at)
	s.mu.Unlock()
	if !right() {
		return errWrong
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kept = s.recent(address)
	if i := slices.Index(kept, at); i >= 0 {
		s.failures[address] = slices.Delete(kept, i, i+1)
		s.recent(address)
	}
	return nil
}

func (s *Server) succeeded(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, s.address(r))
}
