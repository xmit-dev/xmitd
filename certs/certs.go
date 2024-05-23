package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	etcdc "go.etcd.io/etcd/client/v3"
)

type User struct {
	Registration *registration.Resource
	Key          crypto.PrivateKey
}

func (u User) GetEmail() string {
	return "certs@xmit.dev"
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

func Launch(etcd *etcdc.Client) (*lego.Client, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	user := User{
		Key: privateKey,
	}

	cfg := lego.NewConfig(user)
	cfg.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, err
	}

	err = client.Challenge.SetHTTP01Provider(&EtcdProvider{Client: etcd})
	if err != nil {
		return nil, err
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, err
	}
	user.Registration = reg

	return client, nil
}
