retcdis: main.go
	GOOS=linux GOARCH=arm64 go build -o retcdis .

.PHONY: deploy
deploy: retcdis
	rsync -aP retcdis xmit0: && ssh xmit0 'bash -c "install retcdis /usr/local/bin/retcdis && systemctl restart retcdis"'
	rsync -aP retcdis xmit1: && ssh xmit1 'bash -c "install retcdis /usr/local/bin/retcdis && systemctl restart retcdis"'
	rsync -aP retcdis xmit2: && ssh xmit2 'bash -c "install retcdis /usr/local/bin/retcdis && systemctl restart retcdis"'
