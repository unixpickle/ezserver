package ezserver

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
)

// HTTPS is an HTTPS server instance which can listen on one port at a time.
type HTTPS struct {
	*HTTP
	config *TLSConfig

	managerLock sync.RWMutex
	manager     *ACMEManager
}

// NewHTTPS creates a new HTTPS server with a given handler.
// The server will not be started.
func NewHTTPS(handler http.Handler, config *TLSConfig) *HTTPS {
	return &HTTPS{HTTP: NewHTTP(handler), config: config.Clone()}
}

// SetTLSConfig sets the TLSConfig on the server.
// This may stop and restart the server.
func (h *HTTPS) SetTLSConfig(c *TLSConfig) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	h.config = c.Clone()
	if h.listener == nil {
		return nil
	}
	if err := h.stopInternal(); err != nil {
		return err
	}
	return h.startInternal(h.listenPort)
}

// Start runs the HTTP server on a given port.
func (h *HTTPS) Start(port int) error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.startInternal(port)
}

// Stop stops accepting HTTPS connections and stops certificate maintenance.
func (h *HTTPS) Stop() error {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.stopInternal()
}

func (h *HTTPS) stopInternal() error {
	err := h.HTTP.stopInternal()
	h.managerLock.Lock()
	manager := h.manager
	h.manager = nil
	h.managerLock.Unlock()
	if manager != nil {
		manager.Stop()
	}
	return err
}

// TLSConfig returns the TLSConfig for the server.
func (h *HTTPS) TLSConfig() *TLSConfig {
	h.mutex.RLock()
	defer h.mutex.RUnlock()
	return h.config.Clone()
}

// HandleAutocertRequest handles HTTP requests to verify
// with an ACME authority that we own a domain.
// If the request is not a verification request, false is
// returned and a downstream handler should be used.
func (h *HTTPS) HandleAutocertRequest(w http.ResponseWriter, r *http.Request) bool {
	h.managerLock.RLock()
	manager := h.manager
	h.managerLock.RUnlock()
	if manager == nil {
		return false
	}

	handled := manager.issuer.HandleHTTPChallenge(w, r)
	if handled {
		log.Printf("handling autocert request succeeded %v %s %s", w.Header(), r.URL, r.RemoteAddr)
	}
	return handled
}

func (h *HTTPS) startInternal(port int) error {
	if port <= 0 || port > 65535 {
		return ErrInvalidPort
	} else if h.listener != nil {
		return ErrAlreadyListening
	}

	config, manager, err := h.config.ToConfig()
	if err != nil {
		return err
	}

	tcpListener, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		if manager != nil {
			manager.Stop()
		}
		return err
	}
	h.managerLock.Lock()
	oldManager := h.manager
	h.manager = manager
	h.managerLock.Unlock()
	if oldManager != nil {
		oldManager.Stop()
	}
	listener := tls.NewListener(tcpListener, config)
	h.listener = &listener

	h.loopDone = make(chan struct{})
	go h.serverLoop(h.listener, h.loopDone, "https")

	h.listenPort = port

	return nil
}
