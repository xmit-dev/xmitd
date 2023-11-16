import { Header } from "./header.tsx";
import { State } from "./app.tsx";

export function Admin({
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
      {path}
    </div>
  );
}
