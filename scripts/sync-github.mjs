#!/usr/bin/env node
/**
 * PHOENIX APEX · DevOps Automated Verify & GitHub Sync Script
 * - Kiểm tra bảo mật (chặn API key, token, mật khẩu, private key)
 * - Bảo vệ file quan trọng (không cho phép xóa nhầm)
 * - Kiểm tra lỗi HTML / CSS / JavaScript (vm.Script + tag balance + duplicate IDs)
 * - Kiểm tra xung đột nhánh main với remote origin trước khi push
 * - Tự động git add, git commit, git push và xuất báo cáo chuẩn
 *
 * Usage:
 *   node scripts/sync-github.mjs --verify-only
 *   node scripts/sync-github.mjs --message "feat: update ..."
 */
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';

const ROOT = process.cwd();
const args = process.argv.slice(2);
const VERIFY_ONLY = args.includes('--verify-only');
const NO_PUSH = args.includes('--no-push');
const msgIdx = args.indexOf('--message');
const CUSTOM_MSG = msgIdx >= 0 ? args[msgIdx + 1] : null;

const PROTECTED_FILES = [
  'PHOENIX_APEX_v20.30.2.html',
  'PHOENIX_APEX_v20.31.0.html',
  'README_PHOENIX_APEX.txt',
  'index.html'
];

const SECRET_PATTERNS = [
  { name: 'GitHub Classic Token', re: /\bghp_[A-Za-z0-9]{30,}\b/g },
  { name: 'GitHub Fine-grained Token', re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { name: 'GitHub OAuth Token', re: /\bgho_[A-Za-z0-9]{30,}\b/g },
  { name: 'AWS Access Key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Private Key Block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { name: 'Google API Key', re: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { name: 'Hardcoded Secret Assignment', re: /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|GITHUB_TOKEN|DB_PASSWORD)\s*[:=]\s*['"][^'"]{12,}['"]/gi }
];

function git(cmdArgs, opts = {}) {
  return execFileSync('git', cmdArgs, {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    ...opts
  }).trim();
}

function listProjectFiles(dir = ROOT, rel = '') {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    const r = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...listProjectFiles(full, r));
    else out.push(r);
  }
  return out;
}

function checkProtectedFiles() {
  const missing = PROTECTED_FILES.filter(f => !fs.existsSync(path.join(ROOT, f)));
  if (missing.length) {
    throw new Error(`CHẶN ĐỒNG BỘ: Thiếu file quan trọng: ${missing.join(', ')}`);
  }
}

function scanSecrets(files) {
  const findings = [];
  for (const rel of files) {
    if (rel === 'scripts/sync-github.mjs') continue; // skip scanner regex definitions
    const full = path.join(ROOT, rel);
    const stat = fs.statSync(full);
    if (stat.size > 5 * 1024 * 1024) continue;
    const text = fs.readFileSync(full, 'utf8');
    for (const pat of SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      if (pat.re.test(text)) {
        findings.push(`${rel} (${pat.name})`);
      }
    }
  }
  if (findings.length) {
    throw new Error(`CHẶN BẢO MẬT: Phát hiện dữ liệu nhạy cảm/secret trong: ${findings.join('; ')}`);
  }
}

function validateHtmlFiles(files) {
  const htmlFiles = files.filter(f => f.endsWith('.html'));
  const summary = [];
  let detectedVersion = 'unknown';

  for (const rel of htmlFiles) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');

    // 1. Check balanced core HTML/CSS/JS tags
    const openScripts = (content.match(/<script\b/gi) || []).length;
    const closeScripts = (content.match(/<\/script>/gi) || []).length;
    if (openScripts !== closeScripts) {
      throw new Error(`LỖI HTML (${rel}): Thẻ <script> (${openScripts}) không khớp </script> (${closeScripts}).`);
    }
    const openStyles = (content.match(/<style\b/gi) || []).length;
    const closeStyles = (content.match(/<\/style>/gi) || []).length;
    if (openStyles !== closeStyles) {
      throw new Error(`LỖI CSS (${rel}): Thẻ <style> (${openStyles}) không khớp </style> (${closeStyles}).`);
    }
    if (!/<\/html>\s*$/i.test(content)) {
      throw new Error(`LỖI HTML (${rel}): Thiếu thẻ đóng </html> ở cuối file.`);
    }

    // 2. Check JavaScript syntax in every <script> block
    const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
    let m, scriptCount = 0;
    while ((m = scriptRe.exec(content)) !== null) {
      scriptCount++;
      try {
        new vm.Script(m[1], { filename: `${rel}#script_${scriptCount}` });
      } catch (e) {
        throw new Error(`LỖI JS (${rel} · script #${scriptCount}): ${e.message}`);
      }
    }

    // 3. Check duplicate static HTML IDs outside <script>
    const noScripts = content.replace(scriptRe, '');
    const idRe = /\bid\s*=\s*["']([^"']+)["']/gi;
    const seen = new Set(), dups = [];
    while ((m = idRe.exec(noScripts)) !== null) {
      if (seen.has(m[1])) dups.push(m[1]);
      seen.add(m[1]);
    }
    if (dups.length) {
      throw new Error(`LỖI HTML (${rel}): Trùng lặp ID tĩnh: ${[...new Set(dups)].join(', ')}`);
    }

    // Extract latest version if present
    const vmMatch = content.match(/var\s+VERSION\s*=\s*['"]([0-9]+\.[0-9]+\.[0-9]+)['"]/);
    if (vmMatch && rel.includes('v20.31')) detectedVersion = 'v' + vmMatch[1];

    summary.push({ file: rel, scripts: scriptCount, uniqueIds: seen.size, ok: true });
  }
  return { summary, detectedVersion };
}

const LIVE_WEBSITE_URL = 'https://game-1c5m.netlify.app';

function parseRemoteUrls(remoteUrl) {
  if (!remoteUrl) return { repoUrl: null, pagesUrl: LIVE_WEBSITE_URL };
  // Handle https://github.com/user/repo(.git) or git@github.com:user/repo(.git)
  const m = remoteUrl.match(/github\.com[:/]([^/]+)\/([^/.]+)(?:\.git)?$/i);
  if (!m) return { repoUrl: remoteUrl, pagesUrl: LIVE_WEBSITE_URL };
  const owner = m[1], repo = m[2];
  return {
    repoUrl: `https://github.com/${owner}/${repo}`,
    pagesUrl: LIVE_WEBSITE_URL
  };
}

function main() {
  const files = listProjectFiles();

  // 1. Protect important files
  checkProtectedFiles();

  // 2. Scan for secrets/tokens/passwords
  scanSecrets(files);

  // 3. Validate HTML / CSS / JS
  const { summary, detectedVersion } = validateHtmlFiles(files);
  console.log(`✅ Kiểm tra hợp lệ: ${summary.map(x => `${x.file} (${x.scripts} scripts)`).join(', ')}`);

  if (VERIFY_ONLY) {
    console.log('✅ Chế độ --verify-only hoàn tất (không commit/push).');
    return;
  }

  // 4. Verify branch is main
  const branch = git(['branch', '--show-current']);
  if (branch !== 'main') {
    throw new Error(`CHẶN ĐỒNG BỘ: Nhánh hiện tại là "${branch}", yêu cầu nhánh "main".`);
  }

  // 5. Check remote & conflict guard BEFORE commit/push
  let remoteUrl = '';
  try { remoteUrl = git(['remote', 'get-url', 'origin']); } catch (_) {}

  if (remoteUrl && !NO_PUSH) {
    try {
      git(['fetch', 'origin']);
      const counts = git(['rev-list', '--left-right', '--count', 'HEAD...origin/main']);
      const [ahead, behind] = counts.split(/\s+/).map(Number);
      if (behind > 0) {
        throw new Error(`PHÁT HIỆN XUNG ĐỘT / CHƯA ĐỒNG BỘ: Nhánh local đang chậm hơn origin/main ${behind} commit (ahead=${ahead}, behind=${behind}). Đã dừng để không ghi đè thay đổi trên GitHub!`);
      }
    } catch (e) {
      if (String(e.message).includes('PHÁT HIỆN XUNG ĐỘT')) throw e;
      // origin/main may not exist yet on an empty brand-new repo — safe to proceed
    }
  }

  // 6. Stage & commit if there are changes
  const statusBefore = git(['status', '--porcelain']);
  const changedFiles = statusBefore
    ? statusBefore.split(/\r?\n/).filter(Boolean).map(l => l.slice(3).trim())
    : [];

  let committed = false;
  const commitMsg = CUSTOM_MSG || `chore(release): update PHOENIX APEX ${detectedVersion}`;
  if (changedFiles.length > 0) {
    git(['add', '-A']);
    git(['commit', '-m', commitMsg]);
    committed = true;
  }

  // 7. Push if remote origin is configured
  let githubStatus = 'LOCAL_READY_NO_REMOTE';
  if (remoteUrl && !NO_PUSH) {
    git(['push', '-u', 'origin', 'main']);
    githubStatus = 'PUSHED_TO_ORIGIN_MAIN';
  } else if (NO_PUSH) {
    githubStatus = 'COMMITTED_LOCAL_ONLY';
  }

  const { repoUrl, pagesUrl } = parseRemoteUrls(remoteUrl);
  const headHash = git(['rev-parse', '--short', 'HEAD']);

  console.log('\n=== BÁO CÁO ĐỒNG BỘ GITHUB ===');
  console.log(JSON.stringify({
    version: detectedVersion,
    branch,
    commit: headHash,
    committed,
    commitMessage: commitMsg,
    changedFiles,
    githubStatus,
    repositoryUrl: repoUrl || 'Chưa kết nối remote origin',
    websiteUrl: pagesUrl || 'Chưa kích hoạt (sẽ có sau khi kết nối GitHub + bật Pages)'
  }, null, 2));
}

try {
  main();
} catch (err) {
  console.error('❌ ' + (err && err.message ? err.message : String(err)));
  process.exit(1);
}
