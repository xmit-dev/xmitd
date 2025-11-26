.PHONY: deploy
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o xcertsd .
	rsync -aP xcertsd x0: && ssh x0 'bash -c "install xcertsd /usr/local/bin/xcertsd && systemctl daemon-reload && systemctl restart xcertsd"'
	rsync -aP xcertsd x1: && ssh x1 'bash -c "install xcertsd /usr/local/bin/xcertsd && systemctl daemon-reload && systemctl restart xcertsd"'
	rsync -aP xcertsd x2: && ssh x2 'bash -c "install xcertsd /usr/local/bin/xcertsd && systemctl daemon-reload && systemctl restart xcertsd"'
