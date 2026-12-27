package netif

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ApostolDmitry/vpner/internal/vpnkind"
)

const interfaceStatusURL = "http://127.0.0.1:79/rci/show/interface"

type routerClient struct {
	httpClient *http.Client
}

func newRouterClient(client *http.Client) *routerClient {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &routerClient{httpClient: client}
}

func (c *routerClient) FetchInterfaces(ctx context.Context) (map[string]Interface, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, interfaceStatusURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch interfaces: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch interfaces: HTTP %s", resp.Status)
	}

	var interfacesMap map[string]Interface
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(&interfacesMap); err != nil {
		return nil, fmt.Errorf("failed to unmarshal interface JSON: %w", err)
	}
	// Only a complete response can be used to mark missing interfaces down.
	if interfacesMap == nil {
		return nil, fmt.Errorf("router returned a null interface list")
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("read end of interface JSON: %w", err)
		}
		return nil, fmt.Errorf("router returned multiple interface lists")
	}

	for id, iface := range interfacesMap {
		if !vpnkind.IsRouterManaged(iface.Type) {
			delete(interfacesMap, id)
		}
	}
	return interfacesMap, nil
}
