// Plastun addition to libbox: HTTP downloads for the resource updater.
//
// Java cannot speak SOCKS over a unix-domain socket, and tor's SOCKS port is
// one (no TCP port on 127.0.0.1), so downloads through tor are done here.

package libbox

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	"golang.org/x/net/proxy"
)

// PlastunFetch downloads url and returns its body.
//
// socksPath: tor's SOCKS5 unix socket to download through tor, or "" for a
// direct download. timeoutSeconds bounds the whole request; a body larger
// than maxBytes is an error.
func PlastunFetch(url string, socksPath string, timeoutSeconds int32, maxBytes int64) ([]byte, error) {
	return PlastunFetchWithIdentity(url, socksPath, timeoutSeconds, maxBytes, "plastun-update")
}

// PlastunFetchWithIdentity can force a separate Tor SOCKS isolation group.
func PlastunFetchWithIdentity(url string, socksPath string, timeoutSeconds int32, maxBytes int64, identity string) ([]byte, error) {
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 30 * time.Second,
	}
	if socksPath != "" {
		// Distinct credentials put update downloads on their own tor circuit.
		dialer, err := proxy.SOCKS5("unix", socksPath, &proxy.Auth{User: identity, Password: "update"}, proxy.Direct)
		if err != nil {
			return nil, err
		}
		contextDialer, ok := dialer.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("socks dialer has no DialContext")
		}
		transport.Proxy = nil
		transport.DialContext = contextDialer.DialContext
	}
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds)*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// Go's default User-Agent, not a browser one: anti-bot walls (gitlab.torproject.org,
	// codeberg.org) answer 403 to a "browser" that cannot run their JavaScript check,
	// and the default is shared by countless programs, so it does not single out the app.
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(next *http.Request, previous []*http.Request) error {
			if len(previous) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			if previous[len(previous)-1].URL.Scheme == "https" && next.URL.Scheme != "https" {
				return fmt.Errorf("HTTPS download redirected to an insecure URL")
			}
			return nil
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxBytes)
	}
	return body, nil
}

// PlastunValidateRuleSet parses the payload with the same decoder as sing-box.
func PlastunValidateRuleSet(data []byte) error {
	rules, err := srs.Read(bytes.NewReader(data), false)
	if err != nil {
		return err
	}
	upgraded, err := rules.Upgrade()
	if err != nil {
		return err
	}
	if len(upgraded.Rules) == 0 {
		return fmt.Errorf("sing-box rule-set is empty")
	}
	return nil
}
