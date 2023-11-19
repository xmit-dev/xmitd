import { State } from "./app.tsx";
import { route } from "preact-router";
import { enroll, signin } from "./webauthn.tsx";

export function Home({
  connect,
  state,
}: {
  connect: () => void;
  state: State;
  path: string;
}) {
  const session = state.kv.get("session");
  if (session !== undefined && session.get(1) !== undefined) {
    route("/admin");
    return <></>;
  }

  return (
    <div class="home">
      <h1>🛰 xmit — launch fast</h1>
      <p>
        <button onClick={() => route("/docs")}>📚 docs</button>
        <button onClick={() => enroll().then(connect).catch(console.log)}>
          🤗 first time
        </button>
        <button onClick={() => signin().then(connect).catch(console.log)}>
          🧐 returning
        </button>
      </p>
    </div>
  );
}
