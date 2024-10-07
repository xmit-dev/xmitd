.PHONY: local deploy
local:
	go run .
deploy:
	GOOS=linux GOARCH=arm64 go build -o xit .
	rsync -aP xit xit: && ssh xit 'bash -c "install xit /usr/local/bin/xit && systemctl restart xit"'
