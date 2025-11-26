.PHONY: deploy
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o xcron .
	rsync -aP xcron x0: && ssh x0 'bash -c "install xcron /usr/local/bin/xcron"'
