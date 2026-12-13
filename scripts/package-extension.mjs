import { execFileSync } from 'node:child_process';
import { existsSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';

const rootDir = resolve(import.meta.dirname, '..');
const targetArg = process.argv.find((arg) => arg.startsWith('--target='));
const target = targetArg ? targetArg.slice('--target='.length) : 'chromium';

const TARGET_DIRS = {
  chromium: { dir: resolve(rootDir, 'dist'), zip: resolve(rootDir, 'dist.zip') },
  firefox: { dir: resolve(rootDir, 'dist-firefox'), zip: resolve(rootDir, 'dist-firefox.zip') },
  safari: { dir: resolve(rootDir, 'dist-safari'), zip: resolve(rootDir, 'dist-safari.zip') },
};

const selected = TARGET_DIRS[target];
if (!selected) {
  console.error(`[Wadjet] Unknown package target "${target}". Use chromium, firefox, or safari.`);
  process.exit(1);
}

console.log(`[Wadjet] Building ${target} target before packaging...`);
execFileSync(process.execPath, [resolve(rootDir, 'scripts/build-extension.mjs'), `--target=${target}`], {
  cwd: rootDir,
  stdio: 'inherit',
});

if (!existsSync(resolve(selected.dir, 'manifest.json'))) {
  console.error(`[Wadjet] Expected manifest.json in ${selected.dir}`);
  process.exit(1);
}

if (existsSync(selected.zip)) {
  rmSync(selected.zip, { force: true });
}

console.log(`[Wadjet] Packaging ${selected.dir} -> ${selected.zip} (root-level manifest.json)...`);
if (process.platform === 'win32') {
  const systemRoot = process.env.SystemRoot || 'C:/Windows';
  const powershellExe = resolve(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const sourceGlob = join(selected.dir, '*');
  execFileSync(
    powershellExe,
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `$ProgressPreference = 'SilentlyContinue'; Compress-Archive -Path '${sourceGlob}' -DestinationPath '${selected.zip}' -Force`,
    ],
    { cwd: rootDir, stdio: 'inherit' },
  );
} else {
  execFileSync('/usr/bin/zip', ['-r', '-q', selected.zip, '.'], {
    cwd: selected.dir,
    stdio: 'inherit',
  });
}

console.log(`[Wadjet] Package ready: ${selected.zip}`);
