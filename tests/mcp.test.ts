import { describe, expect, it } from 'vitest';
import { handleMcpRequest, MCP_PROTOCOL_VERSION, SERVER_INFO } from '../src/mcp.js';

describe('webhook-reliability-workbench MCP server', () => {
  it('handles initialize and tools/list', async () => {
    const init = await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' });
    expect(init?.result).toEqual({
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
    });

    const list = await handleMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
    expect(tools.map((t) => t.name)).toEqual([
      'verify_webhook_signature',
      'generate_webhook_signature',
      'validate_webhook_fixture',
      'list_stored_events',
    ]);
  });

  it('generates and verifies webhook signatures and validates inline fixtures', async () => {
    const rawBody = JSON.stringify({ event: 'invoice.paid', amount: 4900 });
    const secret = 'test-signing-key-2026';

    const genRes = await handleMcpRequest({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'generate_webhook_signature',
        arguments: { rawBody, secret, preset: 'github' },
      },
    });
    const generated = JSON.parse(
      (
        (genRes?.result as { content: Array<{ text: string }> }).content[0] as {
          text: string;
        }
      ).text,
    );
    expect(generated.headerValue).toMatch(/^sha256=[a-f0-9]{64}$/);

    const verifyRes = await handleMcpRequest({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'verify_webhook_signature',
        arguments: {
          rawBody,
          secret,
          signatureHeader: generated.headerValue,
          preset: 'github',
        },
      },
    });
    const verified = JSON.parse(
      (
        (verifyRes?.result as { content: Array<{ text: string }> }).content[0] as {
          text: string;
        }
      ).text,
    );
    expect(verified.valid).toBe(true);

    const fixRes = await handleMcpRequest({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'validate_webhook_fixture',
        arguments: {
          fixture: {
            schemaVersion: '1.0.0',
            metadata: {
              name: 'invoice-paid',
              exportedAt: '2026-12-06T00:00:00Z',
              originalEventId: 'evt-1',
              generator: 'webhook-reliability-workbench',
            },
            request: {
              method: 'POST',
              path: '/webhooks/stripe',
              headers: { 'content-type': 'application/json' },
              query: {},
              contentType: 'application/json',
              contentLength: rawBody.length,
              rawBody,
              body: { event: 'invoice.paid', amount: 4900 },
              isJson: true,
            },
          },
        },
      },
    });
    const validated = JSON.parse(
      (
        (fixRes?.result as { content: Array<{ text: string }> }).content[0] as {
          text: string;
        }
      ).text,
    );
    expect(validated.valid).toBe(true);
  });
});
