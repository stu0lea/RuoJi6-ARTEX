package oob

import (
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	ishclient "github.com/projectdiscovery/interactsh/pkg/client"
	ishserver "github.com/projectdiscovery/interactsh/pkg/server"
)

func TestManualE2E(t *testing.T) {
	serverURL := os.Getenv("OOB_TEST_SERVER")
	if serverURL == "" {
		t.Skip("OOB_TEST_SERVER not set")
	}
	c, err := ishclient.New(&ishclient.Options{
		ServerURL:           serverURL,
		Token:               os.Getenv("OOB_TEST_TOKEN"),
		DisableHTTPFallback: true,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer c.Close()
	url := c.URL()
	t.Logf("url=%s", url)
	// Rewrite <token>.<control-host> to <token>.<callback-domain>.
	if i := strings.Index(url, "."); i > 0 {
		url = url[:i+1] + os.Getenv("OOB_TEST_DOMAIN")
	}
	t.Logf("callback=%s", url)

	got := make(chan *ishserver.Interaction, 4)
	if err := c.StartPolling(time.Second, func(in *ishserver.Interaction) { got <- in }); err != nil {
		t.Fatalf("polling: %v", err)
	}
	if os.Getenv("OOB_TEST_DNS") != "" {
		addrs, err := net.LookupHost(url)
		t.Logf("dns lookup addrs=%v err=%v", addrs, err)
	} else {
		status, err := httpGet("http://" + url)
		if err != nil {
			t.Fatalf("callback request: %v", err)
		}
		t.Logf("callback http status=%d", status)
	}
	select {
	case in := <-got:
		t.Logf("interaction protocol=%s remote=%s", in.Protocol, in.RemoteAddress)
	case <-time.After(20 * time.Second):
		t.Fatal("no interaction received within 20s")
	}
}

func httpGet(url string) (int, error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
