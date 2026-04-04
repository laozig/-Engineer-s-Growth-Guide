const fs = require('fs');
const path = require('path');

const ROOT = process.cwd();
const SCAN_DIRS = ['docs'];
const SCAN_FILES = ['README.md', 'CONTRIBUTING.md'];
const IGNORE_DIRS = new Set(['node_modules', '.git']);

const markdownLinkRegex = /!?\[[^\]]*\]\(([^)]+)\)/g;

function stripCodeBlocks(content) {
  return content.replace(/```[\s\S]*?```/g, '');
}

function walk(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files = [];

  for (const entry of entries) {
    if (IGNORE_DIRS.has(entry.name)) {
      continue;
    }

    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walk(fullPath));
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.md')) {
      files.push(fullPath);
    }
  }

  return files;
}

function resolveTarget(filePath, rawTarget) {
  const normalized = rawTarget.replace(/\\/g, '/').trim();
  const cleanTarget = normalized.split('#')[0].split('?')[0];
  const decoded = decodeURIComponent(cleanTarget);
  const resolved = path.resolve(path.dirname(filePath), decoded);

  if (fs.existsSync(resolved)) {
    return { exists: true, resolved };
  }

  const readmePath = path.join(resolved, 'README.md');
  if (fs.existsSync(readmePath)) {
    return { exists: true, resolved: readmePath };
  }

  return { exists: false, resolved };
}

function shouldSkip(target) {
  return (
    !target ||
    target.startsWith('#') ||
    /^(https?:|mailto:|tel:)/i.test(target) ||
    target.startsWith('<http')
  );
}

function collectMarkdownFiles() {
  const files = [];

  for (const file of SCAN_FILES) {
    const fullPath = path.join(ROOT, file);
    if (fs.existsSync(fullPath)) {
      files.push(fullPath);
    }
  }

  for (const dir of SCAN_DIRS) {
    const fullPath = path.join(ROOT, dir);
    if (fs.existsSync(fullPath)) {
      files.push(...walk(fullPath));
    }
  }

  return files;
}

function main() {
  const markdownFiles = collectMarkdownFiles();
  const issues = [];

  for (const filePath of markdownFiles) {
    const relativeFile = path.relative(ROOT, filePath).replace(/\\/g, '/');
    const content = stripCodeBlocks(fs.readFileSync(filePath, 'utf8'));

    for (const match of content.matchAll(markdownLinkRegex)) {
      const target = match[1].trim();
      if (shouldSkip(target)) {
        continue;
      }

      if (target.includes('\\')) {
        issues.push(`${relativeFile}: 使用了反斜杠链接 -> ${target}`);
        continue;
      }

      const result = resolveTarget(filePath, target);
      if (!result.exists) {
        const missing = path.relative(ROOT, result.resolved).replace(/\\/g, '/');
        issues.push(`${relativeFile}: 无效链接 -> ${target} (解析为 ${missing})`);
      }
    }
  }

  if (issues.length > 0) {
    console.error(`发现 ${issues.length} 个链接问题：`);
    for (const issue of issues) {
      console.error(`- ${issue}`);
    }
    process.exit(1);
  }

  console.log(`已检查 ${markdownFiles.length} 个 Markdown 文件，未发现相对链接问题。`);
}

main();