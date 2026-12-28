package proxy

import (
	"context"
	"crypto/tls"
	"log"
	"os"
	"sync"
	"time"
)

// CertReloader provides zero-downtime hot reloading of TLS certificate & key files.
type CertReloader struct {
	certPath string
	keyPath  string
	mu       sync.RWMutex
	cert     *tls.Certificate
	certMod  time.Time
	keyMod   time.Time
}

func NewCertReloader(certPath, keyPath string) (*CertReloader, error) {
	cr := &CertReloader{certPath: certPath, keyPath: keyPath}
	if err := cr.reload(true); err != nil {
		return nil, err
	}
	return cr, nil
}

func (cr *CertReloader) reload(force bool) error {
	cs, err := os.Stat(cr.certPath)
	if err != nil {
		return err
	}
	ks, err := os.Stat(cr.keyPath)
	if err != nil {
		return err
	}
	cr.mu.RLock()
	unchanged := !force && cr.cert != nil && cs.ModTime().Equal(cr.certMod) && ks.ModTime().Equal(cr.keyMod)
	cr.mu.RUnlock()
	if unchanged {
		return nil
	}
	loaded, err := tls.LoadX509KeyPair(cr.certPath, cr.keyPath)
	if err != nil {
		return err
	}
	cr.mu.Lock()
	cr.cert = &loaded
	cr.certMod = cs.ModTime()
	cr.keyMod = ks.ModTime()
	cr.mu.Unlock()
	return nil
}

func (cr *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cr.mu.RLock()
	defer cr.mu.RUnlock()
	return cr.cert, nil
}

func (cr *CertReloader) Watch(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := cr.reload(false); err != nil {
				log.Printf("[gateway-go] TLS hot-reload failed (keeping previous valid cert): %v", err)
			}
		}
	}
}
