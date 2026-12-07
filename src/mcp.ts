import { Command } from 'commander';
import { createDefaultStore } from './events/store.js';
import { validateFixtureFile } from './fixtures/manager.js';
import { WebhookFixtureSchema } from './fixtures/schema.js';
import { getProviderPreset } from './signatures/presets.js';
import type { SupportedSignatureAlgorithm } from './signatures/types.js';
import { computeSignature, verifySignature } from './signatures/verifier.js';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const SERVER_INFO = {
  name: 'webhook-reliability-workbench',
  version: '0.2.0',
};

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export const MCP_TOOLS = [
  {
    name: 'verify_webhook_signature',
    description:
      'Verify an HMAC or Ed25519 webhook signature header against a raw payload and signing secret (supports Stripe, GitHub, Slack, Svix, or custom presets).',
    inputSchema: {
      type: 'object',
      properties: {
        rawBody: {
          type: 'string',
          description: 'Exact raw webhook payload body string.',
        },
        secret: { type: 'string', description: 'Signing secret or Ed25519 public key.' },
        signatureHeader: {
          type: 'string',
          description: 'Signature header value to verify.',
        },
        preset: {
          type: 'string',
          description: 'Optional provider preset (stripe, github, slack, svix, shopify).',
        },
        algorithm: {
          type: 'string',
          enum: ['sha256', 'sha512', 'sha1', 'ed25519'],
          description: 'Signature algorithm (default sha256).',
        },
        prefix: {
          type: 'string',
          description: 'Expected signature header prefix (e.g. sha256=).',
        },
        encoding: { type: 'string', enum: ['hex', 'base64'] },
        toleranceSeconds: { type: 'number' },
        timestamp: { type: ['number', 'string'] },
        messageId: { type: 'string' },
      },
      required: ['rawBody', 'secret', 'signatureHeader'],
    },
  },
  {
    name: 'generate_webhook_signature',
    description:
      'Compute a deterministic webhook HMAC/Ed25519 signature header for local webhook testing.',
    inputSchema: {
      type: 'object',
      properties: {
        rawBody: { type: 'string', description: 'Raw payload body string to sign.' },
        secret: { type: 'string', description: 'Signing secret or Ed25519 private key.' },
        preset: {
          type: 'string',
          description: 'Optional provider preset (e.g. github, stripe).',
        },
        algorithm: {
          type: 'string',
          enum: ['sha256', 'sha512', 'sha1', 'ed25519'],
        },
        encoding: { type: 'string', enum: ['hex', 'base64'] },
        prefix: { type: 'string' },
        timestamp: {
          type: 'number',
          description: 'Unix seconds timestamp (used for stripe).',
        },
      },
      required: ['rawBody', 'secret'],
    },
  },
  {
    name: 'validate_webhook_fixture',
    description:
      'Validate a webhook fixture JSON file (via filePath) or inline fixture object against WebhookFixtureSchema.',
    inputSchema: {
      type: 'object',
      properties: {
        filePath: { type: 'string', description: 'Path to webhook fixture JSON file.' },
        fixture: { type: 'object', description: 'Inline webhook fixture JSON object.' },
      },
    },
  },
  {
    name: 'list_stored_events',
    description:
      'List captured webhook deliveries from the local JSON/SQLite store directory.',
    inputSchema: {
      type: 'object',
      properties: {
        storePath: {
          type: 'string',
          description: 'Path to local store file or directory.',
        },
        limit: { type: 'number', description: 'Maximum events to return (default 25).' },
        offset: { type: 'number', description: 'Offset for pagination (default 0).' },
      },
    },
  },
] as const;

async function executeTool(
  toolName: string,
  args: Record<string, unknown>,
): Promise<{ isError?: boolean; content: Array<{ type: 'text'; text: string }> }> {
  if (toolName === 'verify_webhook_signature') {
    const rawBody = String(args.rawBody ?? '');
    const secret = String(args.secret ?? '');
    const sigHeader = String(args.signatureHeader ?? '');
    const presetName = typeof args.preset === 'string' ? args.preset : undefined;
    const preset = presetName ? getProviderPreset(presetName) : undefined;

    const result = verifySignature(
      rawBody,
      {
        secret,
        algorithm:
          (args.algorithm as SupportedSignatureAlgorithm | undefined) ??
          preset?.algorithm ??
          'sha256',
        prefix: typeof args.prefix === 'string' ? args.prefix : preset?.signaturePrefix,
        encoding:
          (args.encoding as 'hex' | 'base64' | undefined) ?? preset?.encoding ?? 'hex',
        headerName: preset?.signatureHeader,
        toleranceSeconds:
          typeof args.toleranceSeconds === 'number' ? args.toleranceSeconds : undefined,
        timestamp:
          typeof args.timestamp === 'number' || typeof args.timestamp === 'string'
            ? args.timestamp
            : undefined,
        messageId: typeof args.messageId === 'string' ? args.messageId : undefined,
      },
      sigHeader,
    );
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  }

  if (toolName === 'generate_webhook_signature') {
    const rawBody = String(args.rawBody ?? '');
    const secret = String(args.secret ?? '');
    const presetName = typeof args.preset === 'string' ? args.preset : undefined;
    const preset = presetName ? getProviderPreset(presetName) : undefined;
    const algorithm =
      (args.algorithm as SupportedSignatureAlgorithm | undefined) ??
      preset?.algorithm ??
      'sha256';
    const encoding =
      (args.encoding as 'hex' | 'base64' | undefined) ?? preset?.encoding ?? 'hex';
    const prefix =
      typeof args.prefix === 'string' ? args.prefix : (preset?.signaturePrefix ?? '');

    if (presetName === 'stripe') {
      const ts =
        typeof args.timestamp === 'number'
          ? args.timestamp
          : Math.floor(Date.now() / 1000);
      const digest = computeSignature(`${ts}.${rawBody}`, secret, 'sha256', 'hex');
      const headerValue = `t=${ts},v1=${digest}`;
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                headerName: preset?.signatureHeader ?? 'stripe-signature',
                headerValue,
                timestamp: ts,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    const sig = computeSignature(rawBody, secret, algorithm, encoding);
    const headerValue = `${prefix}${sig}`;
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              headerName: preset?.signatureHeader ?? 'x-signature',
              algorithm,
              encoding,
              headerValue,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  if (toolName === 'validate_webhook_fixture') {
    if (typeof args.filePath === 'string' && args.filePath.trim()) {
      const result = await validateFixtureFile(args.filePath.trim());
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
    }
    if (args.fixture && typeof args.fixture === 'object') {
      const parsed = WebhookFixtureSchema.safeParse(args.fixture);
      if (!parsed.success) {
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  valid: false,
                  errors: parsed.error.issues.map(
                    (i) => `${i.path.join('.')}: ${i.message}`,
                  ),
                },
                null,
                2,
              ),
            },
          ],
        };
      }
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ valid: true, fixture: parsed.data }, null, 2),
          },
        ],
      };
    }
    throw new Error('Provide either "filePath" or inline "fixture" object.');
  }

  if (toolName === 'list_stored_events') {
    const store = await createDefaultStore(
      typeof args.storePath === 'string' && args.storePath.trim()
        ? { type: 'file', filePath: args.storePath.trim() }
        : undefined,
    );
    const limit = typeof args.limit === 'number' ? args.limit : 25;
    const offset = typeof args.offset === 'number' ? args.offset : 0;
    const events = await store.list({ limit, offset });
    const total = await store.count();
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ total, count: events.length, events }, null, 2),
        },
      ],
    };
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

export async function handleMcpRequest(
  req: JsonRpcRequest,
): Promise<JsonRpcResponse | null> {
  const { id, method, params } = req;
  if (method === 'notifications/initialized' || method === '$/cancelRequest') {
    return null;
  }
  const rpcId = id ?? null;
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: rpcId,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id: rpcId, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: rpcId, result: { tools: MCP_TOOLS } };
  }
  if (method === 'tools/call') {
    const toolName = String(params?.name ?? '');
    const args = (params?.arguments ?? {}) as Record<string, unknown>;
    try {
      const result = await executeTool(toolName, args);
      return { jsonrpc: '2.0', id: rpcId, result };
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('Unknown tool:')) {
        return {
          jsonrpc: '2.0',
          id: rpcId,
          error: { code: -32601, message: err.message },
        };
      }
      return {
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          isError: true,
          content: [
            { type: 'text', text: err instanceof Error ? err.message : String(err) },
          ],
        },
      };
    }
  }
  if (id === undefined) return null;
  return {
    jsonrpc: '2.0',
    id: rpcId,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function createMcpCommand(): Command {
  return new Command('mcp')
    .description('Start a Model Context Protocol (MCP) JSON-RPC 2.0 stdio server')
    .action(() => {
      startMcpServer();
    });
}

export function startMcpServer(): void {
  let buffer = Buffer.alloc(0);

  const dispatchMessage = (rawJson: string): void => {
    try {
      const req = JSON.parse(rawJson) as JsonRpcRequest;
      void handleMcpRequest(req).then((res) => {
        if (res) process.stdout.write(`${JSON.stringify(res)}\n`);
      });
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`,
      );
    }
  };

  process.stdin.on('data', (chunk: Buffer) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length > 0) {
      const asText = buffer.toString('utf-8');
      if (asText.startsWith('Content-Length:')) {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        const altEnd = headerEnd === -1 ? buffer.indexOf('\n\n') : headerEnd;
        const sepLen = headerEnd !== -1 ? 4 : 2;
        if (altEnd === -1) break;
        const header = buffer.subarray(0, altEnd).toString('utf-8');
        const match = /Content-Length:\s*(\d+)/i.exec(header);
        if (!match?.[1]) {
          buffer = buffer.subarray(altEnd + sepLen);
          continue;
        }
        const length = parseInt(match[1], 10);
        const total = altEnd + sepLen + length;
        if (buffer.length < total) break;
        const body = buffer.subarray(altEnd + sepLen, total).toString('utf-8');
        buffer = buffer.subarray(total);
        dispatchMessage(body);
      } else {
        const nlIdx = buffer.indexOf('\n');
        if (nlIdx === -1) break;
        const line = buffer.subarray(0, nlIdx).toString('utf-8').trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (line) dispatchMessage(line);
      }
    }
  });
}
