.PHONY: local deploy
local:
	go run .
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o found-as .
	rsync -aP found-as x0:
