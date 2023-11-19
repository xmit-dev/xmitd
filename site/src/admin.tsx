import { Header } from "./header.tsx";
import { State } from "./app.tsx";
import { route } from "preact-router";

export function Admin({
  state,
  path,
  disconnect,
}: {
  state: State;
  path: string;
  sendUpdate: (key: string, value: any) => void;
  disconnect: () => void;
}) {
  const session = state.kv.get("session");
  if (session === undefined || session.get(1) === undefined) {
    route("/");
    return <></>;
  }

  return (
    <div class="with-header">
      <Header state={state} disconnect={disconnect} />
      {path}
    </div>
  );
}
