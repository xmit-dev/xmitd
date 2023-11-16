import { Header } from "./header.tsx";
import { State } from "./app.tsx";

export function Install({
  sendUpdate,
}: {
  state: State;
  sendUpdate: (key: string, value: any) => void;
  path: string;
}) {
  return (
    <div class="with-header">
      <Header sendUpdate={sendUpdate} />
      <h2>Go developers</h2>
      <p>
        Install with <code>go install github.com/xmit-co/xmit@latest</code>
      </p>
      <h2>Everyone else</h2>
      <h3>On Mac</h3>
      <ul>
        <li>
          Install <a href="https://brew.sh/">brew</a>
        </li>
        <li>
          Run <code>brew install xmit-co/tap/xmit</code>
        </li>
      </ul>
      <h3>On Windows and Linux</h3>
      <p>
        Download from the{" "}
        <a href="https://github.com/xmit-co/xmit/releases/latest">
          latest release
        </a>
      </p>
    </div>
  );
}
