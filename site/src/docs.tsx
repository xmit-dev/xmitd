import { Header } from "./header.tsx";
import { State } from "./app.tsx";

export function Docs({
  path,
  sendUpdate,
}: {
  state: State;
  path: string;
  sendUpdate: (key: string, value: any) => void;
}) {
  return (
    <div class="with-header">
      <Header sendUpdate={sendUpdate} />
      <h2>
        Installing <code>xmit</code>
      </h2>
      <h3>Go developers</h3>
      <p>
        Install with <code>go install github.com/xmit-co/xmit@latest</code>
      </p>
      <h3>Everyone else</h3>
      <h4>On Mac</h4>
      <ul>
        <li>
          Install <a href="https://brew.sh/">brew</a>
        </li>
        <li>
          Run <code>brew install xmit-co/tap/xmit</code>
        </li>
      </ul>
      <h4>On Windows and Linux</h4>
      <p>
        Download from the{" "}
        <a href="https://github.com/xmit-co/xmit/releases/latest">
          latest release
        </a>
      </p>
    </div>
  );
}
