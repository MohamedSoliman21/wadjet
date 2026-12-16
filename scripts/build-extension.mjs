import { build } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  existsSync,
  mkdirSync,
  cpSync,
  rmSync,
  readFileSync,
  writeFileSync,
  readdirSync,
  statSync,
} from 'node:fs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const root = resolve(__dirname, '..');

const TARGET_DIRS = {
  chromium: resolve(root, 'dist'),
  firefox: resolve(root, 'dist-firefox'),
  safari: resolve(root, 'dist-safari'),
};

function parseBuildTargets(argv) {
  const targetArg = argv.find((arg) => arg.startsWith('--target='));
  const raw = targetArg ? targetArg.slice('--target='.length).toLowerCase() : 'chromium';
  if (raw === 'all') {
    return ['chromium', 'firefox', 'safari'];
  }
  if (raw === 'chromium' || raw === 'firefox' || raw === 'safari') {
    return [raw];
  }
  throw new Error(`Unsupported build target "${raw}". Expected chromium, firefox, safari, or all.`);
}

/**
 * Generates a browser-specific MV3 manifest from the base public/manifest.json.
 */
function buildTargetManifest(baseManifest, target) {
  const manifest = structuredClone(baseManifest);

  if (target === 'firefox') {
    manifest.background = {
      scripts: ['background.js'],
      type: 'module',
    };
    delete manifest.options_page;
    manifest.options_ui = {
      page: 'options.html',
      open_in_tab: true,
    };
    manifest.browser_specific_settings = {
      gecko: {
        id: 'wadjet@privacy-first.extension',
        strict_min_version: '121.0',
      },
    };
  } else if (target === 'safari') {
    manifest.background = {
      service_worker: 'background.js',
      type: 'module',
    };
    delete manifest.options_page;
    manifest.options_ui = {
      page: 'options.html',
      open_in_tab: true,
    };
    // Safari Web Extensions do not support the `notifications` permission
    manifest.permissions = (manifest.permissions ?? []).filter((p) => p !== 'notifications');
  }

  return manifest;
}

function walkFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...walkFiles(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

function verifyRequiredManifestAssets(manifest, targetDir) {
  const requiredFiles = [
    manifest.background?.service_worker,
    ...(manifest.background?.scripts ?? []),
    manifest.action?.default_popup,
    manifest.options_page,
    manifest.options_ui?.page,
    'report.html',
    'warning.html',
    'onboarding.html',
    ...Object.values(manifest.icons ?? {}),
    ...(manifest.content_scripts?.flatMap((cs) => cs.js ?? []) ?? []),
    ...(manifest.declarative_net_request?.rule_resources?.map((r) => r.path) ?? []),
  ].filter(Boolean);

  for (const rel of requiredFiles) {
    if (!existsSync(resolve(targetDir, rel))) {
      throw new Error(`Manifest references missing file in ${targetDir}: ${rel}`);
    }
  }
  return requiredFiles.length;
}

function verifyDnrRulesets(manifest, targetDir) {
  const ruleResources = manifest.declarative_net_request?.rule_resources ?? [];

  if (ruleResources.length === 0) {
    throw new Error('Missing declarative_net_request rule_resources');
  }

  for (const resource of ruleResources) {
    verifyDnrRuleset(resource, targetDir);
  }
}

function verifyDnrRuleset(resource, targetDir) {
  if (resource.enabled !== false) {
    throw new Error(`DNR ruleset "${resource.id}" MUST be disabled by default`);
  }

  const rules = JSON.parse(readFileSync(resolve(targetDir, resource.path), 'utf-8'));

  if (!Array.isArray(rules) || rules.length === 0) {
    throw new Error(`DNR ruleset file ${resource.path} must be a non-empty JSON array`);
  }

  const seenIds = new Set();

  for (const rule of rules) {
    verifyDnrRule(rule, resource.path, seenIds);
  }
}

function verifyDnrRule(rule, path, seenIds) {
  if (!Number.isInteger(rule?.id) || rule.id <= 0 || seenIds.has(rule.id)) {
    throw new Error(`Invalid or duplicate DNR rule id in ${path}: ${String(rule?.id)}`);
  }

  seenIds.add(rule.id);

  if (rule?.action?.type !== 'block') {
    throw new Error(`Unexpected DNR rule action in ${path} (id ${rule.id})`);
  }

  if (rule?.condition?.domainType !== 'thirdParty') {
    throw new Error(`DNR rule id ${rule.id} in ${path} must be scoped to thirdParty`);
  }
}

function verifyPermissionsAndCsp(manifest) {
  const forbiddenPermissions = [
    'history',
    'cookies',
    'bookmarks',
    'identity',
    'clipboardRead',
    'clipboardWrite',
    'downloads',
    'debugger',
    'proxy',
    'webRequestBlocking',
    'management',
    'geolocation',
  ];
  const permissions = manifest.permissions ?? [];
  for (const perm of forbiddenPermissions) {
    if (permissions.includes(perm)) {
      throw new Error(`Forbidden permission found in manifest: ${perm}`);
    }
  }
  const hostPermissions = manifest.host_permissions ?? [];
  if (hostPermissions.includes('<all_urls>') || hostPermissions.includes('file://*/*')) {
    throw new Error('Forbidden overly broad host_permissions in manifest');
  }
  if (manifest.externally_connectable) {
    throw new Error('Unexpected externally_connectable configuration in manifest');
  }
  if (manifest.web_accessible_resources && manifest.web_accessible_resources.length > 0) {
    throw new Error('Unexpected web_accessible_resources configuration in manifest');
  }

  const csp = manifest.content_security_policy?.extension_pages ?? '';
  if (
    !csp.includes("script-src 'self'") ||
    !csp.includes("object-src 'none'") ||
    !csp.includes("frame-ancestors 'none'") ||
    !csp.includes("form-action 'none'") ||
    csp.includes('unsafe-eval') ||
    csp.includes('unsafe-inline')
  ) {
    throw new Error(`Weak or invalid extension CSP: ${csp}`);
  }
  const connectSrcMatch = /connect-src\s+([^;]+)/i.exec(csp);
  const connectSrc = connectSrcMatch?.[1] ?? '';
  if (connectSrc.includes('http:') || connectSrc.includes('*')) {
    throw new Error(`Overly permissive or plaintext connect-src in extension CSP: ${csp}`);
  }
}

const SECRET_PATTERNS = [
  /AIza[0-9A-Za-z\-_]{30,}/, // Google API key
  /sk_live_[0-9A-Za-z]{20,}/, // Live secret key
  /-----BEGIN (?:RSA |EC |)PRIVATE KEY-----/,
];

function scanBundleForScriptsAndSecrets(allFiles) {
  for (const file of allFiles) {
    if (!isTextAsset(file)) continue;

    const content = readFileSync(file, 'utf-8');

    if (file.endsWith('.html')) {
      verifyHtmlScripts(file, content);
    }

    if (isBackgroundOrContentScript(file)) {
      verifyScriptSafety(file, content);
    } else if (file.endsWith('.js')) {
      verifyUiChunkSafety(file, content);
    }

    if (file.endsWith('content.js')) {
      verifyContentScriptSecrets(file, content);
    }

    verifyHardcodedSecrets(file, content);
  }
}

function isTextAsset(file) {
  return file.endsWith('.html') || file.endsWith('.js') || file.endsWith('.json');
}

function isBackgroundOrContentScript(file) {
  return file.endsWith('background.js') || file.endsWith('content.js');
}

function verifyHtmlScripts(file, content) {
  if (/<script[^>]+src=["']https?:\/\//i.test(content)) {
    throw new Error(`Remote executable script tag found in ${file}`);
  }

  if (/<script(?![^>]+src=)[^>]*>[^<]+<\/script>/i.test(content)) {
    throw new Error(`Inline executable script found in ${file}`);
  }
}

function verifyScriptSafety(file, content) {
  if (
    content.includes('innerHTML') ||
    content.includes('outerHTML') ||
    content.includes('insertAdjacentHTML')
  ) {
    throw new Error(`Forbidden DOM HTML injection API found in ${file}`);
  }

  if (/\bnew\s+Function\s*\(/.test(content)) {
    throw new Error(`Forbidden dynamic code execution (new Function) found in ${file}`);
  }

  if (
    content.includes('__resetInMemoryVolatileStateForTests') ||
    content.includes('__getVolatileStateSizesForTests')
  ) {
    throw new Error(`Test-only helper leaked into production bundle: ${file}`);
  }
}

function verifyUiChunkSafety(file, content) {
  if (content.includes('insertAdjacentHTML')) {
    throw new Error(`Forbidden insertAdjacentHTML reference found in UI bundle: ${file}`);
  }

  if (/\bnew\s+Function\s*\(/.test(content)) {
    throw new Error(`Forbidden dynamic code execution (new Function) found in UI bundle: ${file}`);
  }

  if (
    content.includes('__resetInMemoryVolatileStateForTests') ||
    content.includes('__getVolatileStateSizesForTests')
  ) {
    throw new Error(`Test-only helper leaked into UI bundle: ${file}`);
  }
}

function verifyContentScriptSecrets(file, content) {
  if (content.includes('safeBrowsingApiKey') || content.includes('urlhausAuthKey')) {
    throw new Error(`API key identifier leaked into content script bundle: ${file}`);
  }
}

function verifyHardcodedSecrets(file, content) {
  if (SECRET_PATTERNS.some((pattern) => pattern.test(content))) {
    throw new Error(`Potential hardcoded secret detected in production bundle: ${file}`);
  }
}

/**
 * Automated post-build MV3 security, privacy, and integrity verification.
 */
function verifyDistBundle(target, targetDir) {
  console.log(`[Wadjet] Verifying production MV3 bundle for ${target} in ${targetDir}...`);
  const manifestPath = resolve(targetDir, 'manifest.json');
  if (!existsSync(manifestPath)) {
    throw new Error(`Missing manifest.json in ${targetDir}`);
  }

  const manifest = JSON.parse(readFileSync(manifestPath, 'utf-8'));
  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
  }

  if (target === 'firefox') {
    if (!manifest.browser_specific_settings?.gecko?.id) {
      throw new Error('Firefox manifest must specify browser_specific_settings.gecko.id');
    }
    if (!Array.isArray(manifest.background?.scripts) || manifest.background.scripts.length === 0) {
      throw new Error('Firefox MV3 manifest must specify background.scripts');
    }
  } else if (!manifest.background?.service_worker) {
    throw new Error(`${target} MV3 manifest must specify background.service_worker`);
  }

  const requiredFileCount = verifyRequiredManifestAssets(manifest, targetDir);
  verifyDnrRulesets(manifest, targetDir);
  verifyPermissionsAndCsp(manifest);

  const allFiles = walkFiles(targetDir);
  scanBundleForScriptsAndSecrets(allFiles);

  console.log(
    `[Wadjet] ${target} bundle audit passed (${allFiles.length} files, ${requiredFileCount} manifest assets verified, strict CSP & zero secrets confirmed).`
  );
}

async function buildExtension() {
  const targets = parseBuildTargets(process.argv.slice(2));
  const primaryTarget = targets[0];
  const primaryDir = TARGET_DIRS[primaryTarget];

  console.log(`[Wadjet] Starting MV3 extension build for: ${targets.join(', ')}...`);

  if (existsSync(primaryDir)) {
    rmSync(primaryDir, { recursive: true, force: true });
  }
  mkdirSync(primaryDir, { recursive: true });

  // 1. Build UI pages (popup, report, warning, options)
  console.log('[Wadjet] 1/3 Building React UI pages...');
  await build({
    configFile: false,
    root,
    plugins: [react(), tailwindcss()],
    resolve: {
      alias: { '@': resolve(root, 'src') },
    },
    publicDir: resolve(root, 'public'),
    build: {
      outDir: primaryDir,
      emptyOutDir: false,
      sourcemap: false,
      rollupOptions: {
        input: {
          popup: resolve(root, 'popup.html'),
          report: resolve(root, 'report.html'),
          warning: resolve(root, 'warning.html'),
          options: resolve(root, 'options.html'),
          onboarding: resolve(root, 'onboarding.html'),
        },
        output: {
          entryFileNames: 'assets/[name]-[hash].js',
          chunkFileNames: 'assets/[name]-[hash].js',
          assetFileNames: 'assets/[name]-[hash].[ext]',
        },
      },
    },
  });

  // 2. Build Background Service Worker / Event Script as a single self-contained ES module
  console.log('[Wadjet] 2/3 Building MV3 background worker...');
  await build({
    configFile: false,
    root,
    resolve: {
      alias: { '@': resolve(root, 'src') },
    },
    publicDir: false,
    build: {
      outDir: primaryDir,
      emptyOutDir: false,
      sourcemap: false,
      lib: {
        entry: resolve(root, 'src/background/service-worker.ts'),
        formats: ['es'],
        fileName: () => 'background.js',
      },
      rollupOptions: {
        output: {
          inlineDynamicImports: true,
        },
      },
    },
  });

  // 3. Build Content Script as a single self-contained IIFE (no external module imports)
  console.log('[Wadjet] 3/3 Building MV3 content script...');
  await build({
    configFile: false,
    root,
    resolve: {
      alias: { '@': resolve(root, 'src') },
    },
    publicDir: false,
    build: {
      outDir: primaryDir,
      emptyOutDir: false,
      sourcemap: false,
      lib: {
        entry: resolve(root, 'src/content/index.ts'),
        name: 'WadjetContent',
        formats: ['iife'],
        fileName: () => 'content.js',
      },
      rollupOptions: {
        output: {
          inlineDynamicImports: true,
        },
      },
    },
  });

  // Ensure public static files (manifest, icons, DNR rules) exist in primaryDir
  const publicDir = resolve(root, 'public');
  if (existsSync(publicDir)) {
    cpSync(publicDir, primaryDir, { recursive: true, force: true });
    // Remove unreferenced source icon files so release packages contain only manifest assets
    for (const unusedIcon of ['icons/icon.png', 'icons/icon.svg']) {
      const p = resolve(primaryDir, unusedIcon);
      if (existsSync(p)) rmSync(p, { force: true });
    }
  }

  const baseManifest = JSON.parse(readFileSync(resolve(publicDir, 'manifest.json'), 'utf-8'));

  for (const target of targets) {
    const targetDir = TARGET_DIRS[target];
    if (targetDir !== primaryDir) {
      if (existsSync(targetDir)) {
        rmSync(targetDir, { recursive: true, force: true });
      }
      cpSync(primaryDir, targetDir, { recursive: true, force: true });
    }
    const targetManifest = buildTargetManifest(baseManifest, target);
    writeFileSync(
      resolve(targetDir, 'manifest.json'),
      `${JSON.stringify(targetManifest, null, 2)}\n`,
      'utf-8'
    );
    verifyDistBundle(target, targetDir);
  }

  const targetSummary = targets.map((t) => `${t} (${TARGET_DIRS[t]})`).join(', ');

  console.log(`[Wadjet] Build complete! Targets: ${targetSummary}`);
}

try {
  await buildExtension();
} catch (err) {
  console.error('[Wadjet] Build failed:', err);
  process.exit(1);
}
