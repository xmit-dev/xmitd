import { Link } from "preact-router/match";

export function Header({
  sendUpdate,
}: {
  sendUpdate: (key: string, value: any) => void;
}) {
  return (
    <div class="header">
      <h1>🛰 xmit — launch fast</h1>
      <div>
        <Link activeClassName="header-active" href="/install">
          📥 install
        </Link>
        <Link activeClassName="header-active" href="/admin">
          🛠 admin
        </Link>
        <Link activeClassName="header-active" href="/docs">
          📚 docs
        </Link>
        <Link onClick={() => sendUpdate("logout", undefined)}>🔓 log out</Link>
      </div>
    </div>
  );
}
