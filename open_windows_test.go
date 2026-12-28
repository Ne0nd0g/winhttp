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
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWinHttpOpenProxyPointers(t *testing.T) {
	for _, test := range []struct {
		name, proxy, bypass, wantError string
		access                         int
		wantProxy, wantBypass          bool
	}{
		{name: "automatic", access: WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY},
		{name: "direct ignores proxy strings", access: WINHTTP_ACCESS_TYPE_NO_PROXY, proxy: "ignored", bypass: "ignored"},
		{name: "default", access: WINHTTP_ACCESS_TYPE_DEFAULT_PROXY},
		{name: "absent named arguments", access: WINHTTP_ACCESS_TYPE_NAMED_PROXY},
		{name: "named without bypass", access: WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy: "127.0.0.1:1234", wantProxy: true},
		{name: "named with bypass", access: WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy: "127.0.0.1:1234", bypass: "*.example.test;<local>", wantProxy: true, wantBypass: true},
		{name: "explicit loopback", access: WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy: "127.0.0.1:1234", bypass: "<-loopback>", wantProxy: true, wantBypass: true},
		{name: "invalid proxy", access: WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy: "proxy\x00suffix", wantError: "proxy value"},
		{name: "invalid bypass", access: WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy: "127.0.0.1:1234", bypass: "bypass\x00suffix", wantError: "proxyBypass value"},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxy, bypass, err := winHTTPProxyPointers(test.access, test.proxy, test.bypass)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("conversion error=%v, want %q", err, test.wantError)
				}
				return
			}
			if err != nil || (proxy != nil) != test.wantProxy || (bypass != nil) != test.wantBypass {
				t.Fatalf("proxyNull=%t bypassNull=%t error=%v", proxy == nil, bypass == nil, err)
			}
			if proxy != nil && windows.UTF16PtrToString(proxy) != test.proxy {
				t.Error("proxy changed during UTF-16 conversion")
			}
			if bypass != nil && windows.UTF16PtrToString(bypass) != test.bypass {
				t.Error("bypass changed during UTF-16 conversion")
			}
		})
	}
}

// TestWinHttpOpenBypassComparison records observations, not routing acceptance.
// Each variant uses the same native syscall, destination, proxy and request.
// Non-loopback proxy tests separately check explicit client routing.
func TestWinHttpOpenBypassComparison(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		_, _ = w.Write([]byte("comparison-response"))
	}))
	defer origin.Close()
	proxy, proxyHits := newLoopbackProxy(t, origin)
	defer proxy.Close()
	proxyName := proxy.Listener.Addr().String()
	destination, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(destination.Port())
	if err != nil {
		t.Fatal(err)
	}
	userAgent, err := windows.UTF16PtrFromString("WinHTTP proxy comparison")
	if err != nil {
		t.Fatal(err)
	}
	for _, available := range []bool{true, false} {
		if !available {
			proxy.Close()
		}
		for _, variant := range []string{"empty-string", "null", "loopback-token"} {
			bypassValue := ""
			if variant == "loopback-token" {
				bypassValue = "<-loopback>"
			}
			proxyPointer, bypassPointer, err := winHTTPProxyPointers(WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxyName, bypassValue)
			if err != nil {
				t.Fatal(err)
			}
			if variant == "empty-string" {
				// Preserve the failed candidate's non-null empty-string argument.
				bypassPointer = new(uint16)
			}
			beforeOrigin, beforeProxy := originHits.Load(), proxyHits.Load()
			body, requestErr := func() ([]byte, error) {
				session, err := winHTTPOpen(userAgent, WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxyPointer, bypassPointer, WINHTTP_FLAG_NONE)
				if err != nil {
					return nil, err
				}
				defer WinHttpCloseHandle(session)
				connection, err := WinHttpConnect(session, destination.Hostname(), uint32(port))
				if err != nil {
					return nil, err
				}
				defer WinHttpCloseHandle(connection)
				request, err := WinHttpOpenRequest(connection, http.MethodGet, "/", "", WINHTTP_NO_REFERER, []string{WINHTTP_DEFAULT_ACCEPT_TYPES}, WINHTTP_FLAG_NONE)
				if err != nil {
					return nil, err
				}
				defer WinHttpCloseHandle(request)
				// Bound each diagnostic request as well as the whole test process.
				timeout := make([]byte, 4)
				binary.LittleEndian.PutUint32(timeout, 2000)
				for _, option := range []uint32{WINHTTP_OPTION_CONNECT_TIMEOUT, WINHTTP_OPTION_SEND_TIMEOUT, WINHTTP_OPTION_RECEIVE_TIMEOUT} {
					if err := WinHttpSetOption(request, option, timeout); err != nil {
						return nil, err
					}
				}
				if err := WinHttpSendRequest(request, "", 0, 0, 0, 0, 0); err != nil {
					return nil, err
				}
				if err := WinHttpReceiveResponse(request); err != nil {
					return nil, err
				}
				return WinHttpReadData(request, 1024)
			}()
			t.Logf("BYPASS_COMPARISON variant=%s available=%t access=%d proxyNull=%t bypassNull=%t proxy=%d origin=%d body=%q error=%v",
				variant, available, WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxyPointer == nil, bypassPointer == nil,
				proxyHits.Load()-beforeProxy, originHits.Load()-beforeOrigin, body, requestErr)
		}
	}
	t.Log(fmt.Sprintf("comparison destination=%s proxy=%s (generated fixture endpoints only)", origin.URL, proxyName))
}
