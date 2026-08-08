package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io/ioutil"
	"net/http"
	"os/exec"
	"strings"

	"github.com/gorilla/mux"
)

// Server ...
type Server struct {
	r       *mux.Router
	method  string
	path    string
	port    uint
	command string
	secret  string
}

// Config ...
type Config struct {
	Method  string
	Path    string
	Port    uint
	Command string
	Secret  string
}

// NewServer ...
func NewServer(config *Config) *Server {
	r := mux.NewRouter()
	s := &Server{
		r:       r,
		method:  strings.ToUpper(config.Method),
		port:    config.Port,
		path:    config.Path,
		command: config.Command,
		secret:  config.Secret,
	}

	r.HandleFunc(config.Path, s.Handler).Methods(s.method)
	fmt.Printf("Method: %s\n", s.method)
	fmt.Printf("Path: %s\n", s.path)
	fmt.Printf("Command: %s\n", s.command)
	return s
}

// Start ...
func (s *Server) Start() error {
	// Fail closed: without a secret every request would skip HMAC and run
	// the configured command via bash (body echoed into the pipeline).
	if strings.TrimSpace(s.secret) == "" {
		return fmt.Errorf("SECRET (or SECRET_TOKEN / -secret) is required")
	}
	fmt.Printf("Listening on port %d\n", s.port)
	return http.ListenAndServe(fmt.Sprintf("0.0.0.0:%d", s.port), s.r)
}

// Handler ...
func (s *Server) Handler(w http.ResponseWriter, r *http.Request) {
	b, err := ioutil.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, err.Error())
		return
	}

	if strings.TrimSpace(s.secret) == "" {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "webhook secret not configured")
		return
	}

	headerSig := r.Header.Get("X-Hub-Signature-256")
	sig := hmacSig(s.secret, b)
	expectedSig := fmt.Sprintf("sha256=%x", sig)
	if !hmac.Equal([]byte(headerSig), []byte(expectedSig)) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, http.StatusText(http.StatusUnauthorized))
		return
	}

	cmd := fmt.Sprintf("echo %q | %s", string(b), s.command)
	out, err := exec.Command("bash", "-c", cmd).Output()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, err.Error())
		return
	}

	w.WriteHeader(http.StatusOK)
	w.Write(out)
}

func hmacSig(secret string, message []byte) []byte {
	hash := hmac.New(sha256.New, []byte(secret))
	hash.Write(message)

	return hash.Sum(nil)
}
