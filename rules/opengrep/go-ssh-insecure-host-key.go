//go:build ignore

// Annotated test file for go-ssh-insecure-host-key. Deliberately vulnerable: do not run.
package sample

import (
	"net"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func dial(user string, auth []ssh.AuthMethod) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: user,
		Auth: auth,
		// ruleid: go-ssh-insecure-host-key
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
}

func dialNil(user string) *ssh.ClientConfig {
	// ruleid: go-ssh-insecure-host-key
	return &ssh.ClientConfig{
		User:            user,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error { return nil },
	}
}

func dialKnown(user string) (*ssh.ClientConfig, error) {
	cb, err := knownhosts.New("/home/app/.ssh/known_hosts")
	if err != nil {
		return nil, err
	}
	// ok: go-ssh-insecure-host-key
	return &ssh.ClientConfig{User: user, HostKeyCallback: cb}, nil
}

func dialFixed(user string, key ssh.PublicKey) *ssh.ClientConfig {
	// ok: go-ssh-insecure-host-key
	return &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(key)}
}

// ---- Adversarial cases ----

func r5Callback() *ssh.ClientConfig {
	// ruleid: go-ssh-insecure-host-key
	return &ssh.ClientConfig{
		User:            "deploy",
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error { return nil },
	}
}

func r5KnownHosts(path string) (*ssh.ClientConfig, error) {
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, err
	}
	// ok: go-ssh-insecure-host-key
	return &ssh.ClientConfig{User: "deploy", HostKeyCallback: cb}, nil
}

func r5Fixed(pub ssh.PublicKey) *ssh.ClientConfig {
	// ok: go-ssh-insecure-host-key
	return &ssh.ClientConfig{User: "deploy", HostKeyCallback: ssh.FixedHostKey(pub)}
}
