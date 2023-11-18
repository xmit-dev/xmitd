import { Header } from "./header.tsx";
import { State } from "./app.tsx";

export function Docs({
  state,
  sendUpdate,
}: {
  state: State;
  path: string;
  sendUpdate: (key: string, value: any) => void;
}) {
  return (
    <div class="with-header">
      <Header state={state} sendUpdate={sendUpdate} />
      <div class="body docs">
        <h2>
          📥 Install <code>xmit</code>
        </h2>
        <h3>Go developers</h3>
        <p>
          Install with <code>go install github.com/xmit-co/xmit@latest</code>{" "}
          and make sure your <code>PATH</code> includes{" "}
          <code>$(go env GOPATH)/bin</code>.
        </p>
        <h3>On Mac</h3>
        <ul>
          <li>
            Install <a href="https://brew.sh/">brew</a> if you haven't already;
          </li>
          <li>
            Run <code>brew install xmit-co/tap/xmit</code>.
          </li>
        </ul>
        <h3>On Windows and Linux</h3>
        <p>
          Download from the{" "}
          <a href="https://github.com/xmit-co/xmit/releases/latest">
            latest release
          </a>
          and place the <code>xmit</code> binary in your <code>PATH</code>.
        </p>
        <h2>📇 Configure DNS</h2>
        <p>
          Point your domain(s) to our services by creating a{" "}
          <code>CNAME 42.xmit.co</code>, where <code>42</code> is your team
          number. If you use a CDN, you also need to create a{" "}
          <code>TXT "xmit=42"</code>.
        </p>
      </div>
    </div>
  );
}
