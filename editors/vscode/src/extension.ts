import * as vscode from "vscode";
import {
  Executable,
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
} from "vscode-languageclient/node";

let client: LanguageClient | undefined;
let outputChannel: vscode.OutputChannel | undefined;

function getServerExecutable(): Executable {
  const cfg = vscode.workspace.getConfiguration("tektite");
  const command = (cfg.get<string>("serverPath") || "tektite").trim() || "tektite";
  const args = cfg.get<string[]>("serverArgs") ?? ["lsp"];
  return {
    command,
    args,
  };
}

async function startClient(context: vscode.ExtensionContext): Promise<void> {
  if (!outputChannel) {
    outputChannel = vscode.window.createOutputChannel("Tektite Language Server");
    context.subscriptions.push(outputChannel);
  }

  const run = getServerExecutable();
  const serverOptions: ServerOptions = { run, debug: run };

  const clientOptions: LanguageClientOptions = {
    documentSelector: [{ scheme: "file", language: "tektite" }],
    synchronize: {
      fileEvents: vscode.workspace.createFileSystemWatcher("**/*.{tek,toml}"),
    },
    outputChannel,
  };

  const nextClient = new LanguageClient(
    "tektite",
    "Tektite Language Server",
    serverOptions,
    clientOptions
  );

  client = nextClient;
  try {
    await nextClient.start();
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    outputChannel.appendLine(`Failed to start \`${run.command} ${(run.args ?? []).join(" ")}\`: ${detail}`);
    void vscode.window
      .showErrorMessage(
        `Tektite LSP failed to start (\`${run.command}\`). Ensure \`tektite\` is on your PATH or configure \`tektite.serverPath\`.`,
        "Open Settings"
      )
      .then((choice) => {
        if (choice === "Open Settings") {
          void vscode.commands.executeCommand(
            "workbench.action.openSettings",
            "tektite.serverPath"
          );
        }
      });
  }
}

async function stopClient(): Promise<void> {
  if (!client) {
    return;
  }
  const active = client;
  client = undefined;
  try {
    await active.stop();
  } catch {
    // Ignore errors when stopping an already-exited server.
  }
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  context.subscriptions.push(
    vscode.commands.registerCommand("tektite.restartServer", async () => {
      await stopClient();
      await startClient(context);
    }),
    vscode.workspace.onDidChangeConfiguration(async (ev) => {
      if (
        ev.affectsConfiguration("tektite.serverPath") ||
        ev.affectsConfiguration("tektite.serverArgs")
      ) {
        await stopClient();
        await startClient(context);
      }
    })
  );

  await startClient(context);
}

export async function deactivate(): Promise<void> {
  await stopClient();
}
