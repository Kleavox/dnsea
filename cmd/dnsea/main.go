package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Kleavox/dnsea/internal/adguard"
	"github.com/Kleavox/dnsea/internal/enroll"
	"github.com/Kleavox/dnsea/internal/seal"
	"github.com/Kleavox/dnsea/internal/store"
	"github.com/Kleavox/dnsea/internal/web"
)

var version = "dev"

const (
	reconcileEvery = 10 * time.Minute
	retryAfter     = 30 * time.Second
)

func pause(err error) time.Duration {
	if err != nil {
		return retryAfter
	}
	return reconcileEvery
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "health":
			os.Exit(health(os.Getenv("LISTEN")))
		case "reset-admin":
			if err := resetAdmin(os.Getenv, os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		}
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func health(listen string) int {
	if listen == "" {
		listen = ":8080"
	}
	port := listen[strings.LastIndex(listen, ":")+1:]
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func open(c config) (*store.Store, error) {
	saved, err := store.Open(c.DataDir, c.Key)
	if err != nil {
		return nil, err
	}
	if _, err := saved.Read(); err != nil {
		return nil, fmt.Errorf("read %s: %w", store.File, err)
	}
	return saved, nil
}

func resetAdmin(getenv func(string) string, out io.Writer) error {
	c, _ := load(getenv)
	if len(c.Key) != 32 {
		return errors.New("ENCRYPTION_KEY must be set to the app's key")
	}
	saved, err := open(c)
	if err != nil {
		return err
	}
	if err := saved.Update(func(state *store.State) error {
		state.Admin, state.Pending = nil, nil
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintln(out, "The admin account is removed; people and their addresses are kept. Open "+c.Origin+"/setup; the app then writes a new setup code to its log.")
	return nil
}

func run() error {
	c, problems := load(os.Getenv)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	saved, err := open(c)
	if err != nil {
		return err
	}
	for _, note := range c.Retired {
		log.Print(note)
	}
	if c.ForceLocal {
		log.Print("local sign-in is on because LOCAL_SIGN_IN is set; remove it when you are back in")
	}
	cookies, err := seal.New(seal.Derive(c.Key, "dnsea cookie"))
	if err != nil {
		return err
	}
	dns := adguard.New(c.AdGuardURL, c.AdGuardUser, c.AdGuardPassword, nil)
	service := &enroll.Service{Store: saved, DNS: dns, Now: time.Now}
	saved.Tidy = service.Tidy
	server := &web.Server{
		Service: service,
		AdGuard: dns,
		Origin:  c.Origin,
		Cookies: cookies,
		Trusted: c.Trusted,
		Version: version,
		Log:     log.Printf,
		Now:     time.Now,

		ForceLocal: c.ForceLocal,
	}
	httpServer := &http.Server{
		Addr:              c.Listen,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	server.Prepare()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go reconcile(ctx, service)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpServer.Shutdown(shutdown)
	}()
	log.Printf("dnsea %s listening on %s", version, c.Listen)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func reconcile(ctx context.Context, service *enroll.Service) {
	for {
		err := service.Reconcile(ctx)
		if err != nil && ctx.Err() == nil {
			log.Printf("reconcile: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause(err)):
		}
	}
}
