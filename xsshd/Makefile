.PHONY: deploy run tunnel

xsshd: main.go
	GOOS=linux GOARCH=arm64 go build -o xsshd .

privkey.pem:
	openssl ecparam -genkey -name prime256v1 -out privkey.pem

csr.pem: privkey.pem
	openssl req -new -out csr.pem -key privkey.pem -config openssl.cnf

fullchain.pem: privkey.pem csr.pem
	openssl x509 -req -days 10000 -in csr.pem -signkey privkey.pem -out fullchain.pem

ssh_host_rsa_key:
	ssh-keygen -q -N '' -t rsa -b 4096 -f ssh_host_rsa_key

ssh_host_ecdsa_key:
	ssh-keygen -q -N '' -t ecdsa -f ssh_host_ecdsa_key

ssh_host_ed25519_key:
	ssh-keygen -q -N '' -t ed25519 -f ssh_host_ed25519_key

deploy: xsshd
	rsync -aP xsshd xmit0: && ssh xmit0 'bash -c "install xsshd /usr/local/bin/xsshd; systemctl restart xsshd"'
	rsync -aP xsshd xmit1: && ssh xmit1 'bash -c "install xsshd /usr/local/bin/xsshd; systemctl restart xsshd"'
	rsync -aP xsshd xmit2: && ssh xmit2 'bash -c "install xsshd /usr/local/bin/xsshd; systemctl restart xsshd"'

run: main.go fullchain.pem privkey.pem ssh_host_rsa_key ssh_host_ecdsa_key ssh_host_ed25519_key
	go run . -domain srvtest -https-chain-path fullchain.pem -https-key-path privkey.pem -ssh-host-keys-path . -https-port 4443 -ssh-port 2222
