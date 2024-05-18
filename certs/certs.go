package certs

import (
	"context"
	"crypto"
	"github.com/go-acme/lego/v4/registration"
	etcdc "go.etcd.io/etcd/client/v3"
)

type User struct {
	Registration *registration.Resource
	Key          crypto.PrivateKey
}

func (u User) GetEmail() string {
	return "letsencrypt@xmit.co"
}

func (u User) GetRegistration() *registration.Resource {
	return u.Registration
}

func (u User) GetPrivateKey() crypto.PrivateKey {
	return u.Key
}

type EtcdProvider struct {
	Client *etcdc.Client
}

func (e *EtcdProvider) Present(domain, token, keyAuth string) error {
	_, err := e.Client.Put(context.Background(), "/A/"+domain+"/"+token, keyAuth)
	return err
}

func (e *EtcdProvider) CleanUp(domain, token, _ string) error {
	_, err := e.Client.Delete(context.Background(), "/A/"+domain+"/"+token)
	return err
}
