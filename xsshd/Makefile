.PHONY: deploy run tunnel

xsshd: main.go
	GOOS=linux GOARCH=arm64 go build -o xsshd .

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

run: main.go ssh_host_rsa_key ssh_host_ecdsa_key ssh_host_ed25519_key
	go run . -domain srvtest -ssh-host-keys-path . -ssh-port 2222
