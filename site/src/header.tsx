import { Link } from "preact-router/match";
import { State } from "./app.tsx";

export function Header({
  state,
  sendUpdate,
}: {
  state: State;
  sendUpdate: (key: string, value: any) => void;
}) {
  const session = state.kv.get("session");
  let loggedIn = false;
  if (session !== undefined && session.get(1) !== undefined) {
    loggedIn = true;
  }

  if (loggedIn) {
    return (
      <div class="header">
        <h1>🛰 xmit — launch fast</h1>
        <div>
          <Link activeClassName="header-active" href="/admin">
            🛠 admin
          </Link>
          <Link activeClassName="header-active" href="/docs">
            📚 docs
          </Link>
          <Link onClick={() => sendUpdate("logout", undefined)}>
            🔓 log out
          </Link>
        </div>
      </div>
    );
  }
  return (
    <div class="header">
      <h1>🛰 xmit — launch fast</h1>
      <div>
        <Link activeClassName="header-active" href="/">
          🚪 log in
        </Link>
        <Link activeClassName="header-active" href="/docs">
          📚 docs
        </Link>
      </div>
    </div>
  );
}
