/// <reference types="vitest" />
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { build, defineConfig, type InlineConfig, type Plugin } from 'vite';

/** content-script を IIFE で出す 2 段目のビルドの設定（v1.8.2 T02 / H6）。outDir は 1 段目と同じ出力先 */
export function contentScriptBuildConfig(outDir: string): InlineConfig {
  return {
    configFile: false, // vite.config.ts を読み直さない（プラグインの再帰と、1 段目の入力の混入を防ぐ）
    root: __dirname,
    publicDir: false, // public/ は 1 段目が写す
    logLevel: 'warn',
    build: {
      outDir,
      emptyOutDir: false,
      target: 'esnext',
      rollupOptions: {
        input: resolve(__dirname, 'src/content/content-script.ts'),
        output: {
          format: 'iife',
          inlineDynamicImports: true,
          entryFileNames: 'content/content-script.js',
        },
      },
    },
  };
}

/** 1 段目の書き出しの後に、2 段目（content-script の IIFE）をビルドする */
function contentScriptIifePlugin(): Plugin {
  let outDir = resolve(__dirname, 'dist');
  return {
    name: 'web-inspector-content-script-iife',
    apply: 'build',
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir);
    },
    async closeBundle() {
      await build(contentScriptBuildConfig(outDir));
    },
  };
}

/** WordPress プラグイン脆弱性データを dist/data/wordpress-plugins.json にそのまま出力する */
function wordpressPluginsDataPlugin(): Plugin {
  let rootDir = __dirname;
  let sourcePath = '';
  return {
    name: 'web-inspector-wordpress-plugins-data',
    apply: 'build',
    configResolved(config) {
      rootDir = config.root;
    },
    buildStart() {
      const override = process.env.WORDPRESS_PLUGINS_DATA;
      sourcePath = override
        ? resolve(rootDir, override)
        : resolve(rootDir, 'data', 'advisories', 'wordpress', 'plugins.json');
      if (!existsSync(sourcePath)) {
        this.error(
          `WordPress プラグイン脆弱性データが見つかりません: ${sourcePath} (環境変数 WORDPRESS_PLUGINS_DATA で代替ファイルを指定できます)`
        );
      }
    },
    generateBundle() {
      this.emitFile({
        type: 'asset',
        fileName: 'data/wordpress-plugins.json',
        source: readFileSync(sourcePath),
      });
    },
  };
}

/** WordPress テーマ脆弱性データを dist/data/wordpress-themes.json にそのまま出力する（T02 では未存在なら警告で継続） */
function wordpressThemesDataPlugin(): Plugin {
  let rootDir = __dirname;
  let sourcePath = '';
  let hasSource = false;
  return {
    name: 'web-inspector-wordpress-themes-data',
    apply: 'build',
    configResolved(config) {
      rootDir = config.root;
    },
    buildStart() {
      const override = process.env.WORDPRESS_THEMES_DATA;
      sourcePath = override
        ? resolve(rootDir, override)
        : resolve(rootDir, 'data', 'advisories', 'wordpress', 'themes.json');
      // T02: themes.json がまだ存在しない場合は警告を出してビルドを継続する（T03 で必須化）
      const allowMissingThemes = true;
      hasSource = existsSync(sourcePath);
      if (!hasSource) {
        const message = `WordPress テーマ脆弱性データ (themes.json) が見つかりません: ${sourcePath} (環境変数 WORDPRESS_THEMES_DATA で代替ファイルを指定できます)`;
        if (allowMissingThemes) {
          this.warn(message);
        } else {
          this.error(message);
        }
      }
    },
    generateBundle() {
      if (!hasSource) return;
      this.emitFile({
        type: 'asset',
        fileName: 'data/wordpress-themes.json',
        source: readFileSync(sourcePath),
      });
    },
  };
}

export default defineConfig({
  plugins: [contentScriptIifePlugin(), wordpressPluginsDataPlugin(), wordpressThemesDataPlugin()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'esnext',
    rollupOptions: {
      input: {
        popup: resolve(__dirname, 'popup.html'),
        dashboard: resolve(__dirname, 'dashboard.html'),
        'service-worker': resolve(__dirname, 'src/background/service-worker.ts'),
      },
      output: {
        entryFileNames: (chunkInfo) => {
          if (chunkInfo.name === 'service-worker') {
            return 'background/service-worker.js';
          }
          return 'assets/[name]-[hash].js';
        },
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash].[ext]',
      },
    },
  },
  test: {
    setupFiles: ['tests/setup/advisory-db.ts'],
  },
});
