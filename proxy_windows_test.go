//go:build windows

/*
Copyright (C) 2024 Russel Van Tuyl

winhttp is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
any later version.

winhttp is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with winhttp.  If not, see <http://www.gnu.org/licenses/>.
*/

package winhttp

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestProxyRouting exercises the native Client.Do path, including WinHttpOpen,
// rather than only checking which transport callback was installed.
func TestProxyRouting(t *testing.T) {
	var mu sync.Mutex
	var received []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, fmt.Sprintf("%s %s %s %s", r.Method, r.URL.Path, r.Header.Get("X-Proxy-Test"), body))
		mu.Unlock()
		w.Header().Set("X-Origin", "ok")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("origin-response"))
	}))
	defer origin.Close()
	secureOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, fmt.Sprintf("%s %s %s %s", r.Method, r.URL.Path, r.Header.Get("X-Proxy-Test"), body))
		mu.Unlock()
		w.Header().Set("X-Origin", "ok")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("origin-response"))
	}))
	defer secureOrigin.Close()

	var routed []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		routed = append(routed, r.Method+" "+r.Host)
		mu.Unlock()
		if r.Method == http.MethodConnect {
			upstream, err := net.DialTimeout("tcp", secureOrigin.Listener.Addr().String(), 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			client, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				_ = upstream.Close()
				return
			}
			_, _ = client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			go func() { _, _ = io.Copy(upstream, buffered); _ = upstream.Close() }()
			_, _ = io.Copy(client, upstream)
			_ = client.Close()
			return
		}
		r.URL.Scheme = "http"
		r.URL.Host = origin.Listener.Addr().String()
		r.RequestURI = ""
		response, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = response.Body.Close() }()
		for key, values := range response.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, scheme, wantRoute string
		secure                  bool
	}{
		{"HTTP", "http", "POST proxy.test.invalid", false},
		{"HTTPS", "https", "CONNECT proxy.test.invalid:" + strings.Split(secureOrigin.Listener.Addr().String(), ":")[1], true},
	} {
		t.Run(test.name, func(t *testing.T) {
			port := strings.Split(origin.Listener.Addr().String(), ":")[1]
			if test.secure {
				port = strings.Split(secureOrigin.Listener.Addr().String(), ":")[1]
			}
			request, err := http.NewRequest(http.MethodPost, test.scheme+"://proxy.test.invalid:"+port+"/path", strings.NewReader("request-body"))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("X-Proxy-Test", "checked")
			calls := 0
			client := &Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
				calls++
				return proxyURL, nil
			}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if calls != 1 || response.StatusCode != http.StatusCreated || response.Header.Get("X-Origin") != "ok" || string(body) != "origin-response" {
				t.Fatalf("calls=%d response=%d header=%q body=%q", calls, response.StatusCode, response.Header.Get("X-Origin"), body)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(received) == 0 || received[len(received)-1] != "POST /path checked request-body" || len(routed) == 0 {
				t.Fatalf("origin=%v proxy=%v", received, routed)
			}
			lastRoute := routed[len(routed)-1]
			if !strings.HasPrefix(lastRoute, test.wantRoute) {
				t.Fatalf("proxy route=%q, want prefix %q", lastRoute, test.wantRoute)
			}
		})
	}
}

func TestProxyInvalidDoesNotSend(t *testing.T) {
	var hits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer origin.Close()
	request, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		proxy func(*http.Request) (*url.URL, error)
	}{
		{"callback error", func(*http.Request) (*url.URL, error) { return nil, errors.New("secret-password") }},
		{"userinfo", func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: "localhost:1234", User: url.UserPassword("name", "secret-password")}, nil
		}},
		{"unsupported scheme", func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "socks5", Host: "localhost:1234"}, nil }},
		{"invalid port", func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: "localhost:99999"}, nil }},
		{"missing host", func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http"}, nil }},
		{"malformed host", func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: "localhost;DIRECT:1234"}, nil
		}},
		{"malformed IPv6", func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: "[2001:db8::zz]:1234"}, nil
		}},
		{"path", func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: "localhost:1234", Path: "/ignored"}, nil
		}},
		{"empty query", func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: "localhost:1234", ForceQuery: true}, nil
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &Client{Transport: &http.Transport{Proxy: test.proxy}}
			_, err := client.Do(request)
			if err == nil || strings.Contains(err.Error(), "secret-password") {
				t.Fatalf("expected credential-safe error, got %v", err)
			}
			if hits != 0 {
				t.Fatalf("invalid proxy reached origin %d times", hits)
			}
		})
	}
}

type proxyTestTransport struct{}

func (proxyTestTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected default transport call")
}

func TestProxyExplicitTransportDoesNotReadReplacedDefault(t *testing.T) {
	originalDefault := http.DefaultTransport
	http.DefaultTransport = proxyTestTransport{}
	defer func() { http.DefaultTransport = originalDefault }()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("direct")) }))
	defer origin.Close()
	request, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("explicit transport depends on replaced default: %v", err)
	}
	_ = response.Body.Close()
	request, err = http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&Client{}).Do(request)
	if err == nil || !strings.Contains(err.Error(), "*http.Transport") {
		t.Fatalf("nil transport with unsupported default returned %v", err)
	}
}

func TestProxyNilTransportRetainsAutomaticSelection(t *testing.T) {
	originalDefault := http.DefaultTransport
	defer func() { http.DefaultTransport = originalDefault }()
	defaultProxyCalls := 0
	http.DefaultTransport = &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		defaultProxyCalls++
		return nil, errors.New("global default proxy callback must not run")
	}}
	hits := make(chan struct{}, 2)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- struct{}{}
		_, _ = w.Write([]byte("automatic-direct"))
	}))
	defer origin.Close()
	client := &Client{}
	for attempt := 0; attempt < 2; attempt++ {
		request, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("body"))
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("automatic request %d: %v", attempt+1, err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || string(body) != "automatic-direct" {
			t.Fatalf("automatic request %d body=%q error=%v", attempt+1, body, err)
		}
		if client.Transport != nil || defaultProxyCalls != 0 {
			t.Fatalf("automatic request %d mutated transport=%T or called global proxy %d times", attempt+1, client.Transport, defaultProxyCalls)
		}
	}
	if len(hits) != 2 {
		t.Fatalf("automatic requests reached origin %d times, want 2", len(hits))
	}
}

// TestProxyLoopbackObservation records native behavior, not a proxy-routing
// requirement. WinHTTP can send loopback destinations directly even when an
// explicit proxy is selected. A response after proxy closure is not evidence
// of failure-triggered fallback if the working-proxy request also went direct.
func TestProxyLoopbackObservation(t *testing.T) {
	for _, secure := range []bool{false, true} {
		name := "HTTP"
		if secure {
			name = "HTTPS"
		}
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				body, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || string(body) != "body" || r.Header.Get("X-Proxy-Test") != "loopback" {
					t.Errorf("loopback origin received method=%s body=%q header=%q", r.Method, body, r.Header.Get("X-Proxy-Test"))
				}
				_, _ = w.Write([]byte("loopback-response"))
			})
			origin := httptest.NewUnstartedServer(handler)
			if secure {
				origin.StartTLS()
			} else {
				origin.Start()
			}
			defer origin.Close()
			proxy, proxyHits := newLoopbackProxy(t, origin)
			defer proxy.Close()
			proxyURL := &url.URL{Scheme: "http", Host: proxy.Listener.Addr().String()}
			client := &Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 2 * time.Second}
			request := func() *http.Request {
				r, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("body"))
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-Proxy-Test", "loopback")
				return r
			}
			// Observe the same destination with a working and then closed proxy.
			t.Run("working", func(t *testing.T) {
				response, err := client.Do(request())
				var body []byte
				var readErr error
				if response != nil {
					body, readErr = io.ReadAll(response.Body)
					_ = response.Body.Close()
				}
				t.Logf("working loopback proxy=%d origin=%d error=%v", proxyHits.Load(), hits.Load(), err)
				if response != nil && (response.StatusCode != http.StatusOK || readErr != nil || string(body) != "loopback-response") {
					t.Errorf("unexpected loopback response=%v error=%v readError=%v body=%q", response, err, readErr, body)
				}
			})
			proxy.Close()
			beforeOrigin, beforeProxy := hits.Load(), proxyHits.Load()
			t.Run("unavailable", func(t *testing.T) {
				response, err := client.Do(request())
				if response != nil {
					_ = response.Body.Close()
				}
				originCount, proxyCount := hits.Load()-beforeOrigin, proxyHits.Load()-beforeProxy
				t.Logf("unavailable loopback proxy=%d origin=%d response=%v error=%v", proxyCount, originCount, response != nil, err)
			})
		})
	}
}

// newLoopbackProxy forwards only to the generated origin and counts HTTP or
// CONNECT requests. It never consults the host's proxy configuration.
func newLoopbackProxy(t *testing.T, origin *httptest.Server) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodConnect {
			upstream, err := net.DialTimeout("tcp", origin.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			client, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				_ = upstream.Close()
				return
			}
			defer func() { _ = client.Close() }()
			defer func() { _ = upstream.Close() }()
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			go func() { _, _ = io.Copy(upstream, buffered); _ = upstream.Close() }()
			_, _ = io.Copy(client, upstream)
			return
		}
		r.URL.Scheme = "http"
		r.URL.Host = origin.Listener.Addr().String()
		r.RequestURI = ""
		response, err := transport.RoundTrip(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = response.Body.Close() }()
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	}))
	return proxy, hits
}

func TestProxyNilCallbackMeansDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("direct")) }))
	defer origin.Close()
	request, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	if string(body) != "direct" {
		t.Fatalf("direct response=%q", body)
	}
}
