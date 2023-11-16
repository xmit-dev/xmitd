.PHONY: deploy
deploy:
	GOOS=linux GOARCH=arm64 go build -o bootstrap .
	rsync -aP bootstrap xmit0:
