/**
 * Web Technology & Security Inspector
 * DOMシグナル検証用 最小HTMLフィクスチャ定義 (tests/fixtures/dom-signal-fixtures.ts)
 * 
 * ALL_TECHNOLOGY_RULES のすべての type: 'dom' シグナルに対応する最小HTMLを定義します (T06 / DOC-01)
 */

export interface DomSignalHtmlFixture {
  html: string;
  title?: string;
  headHtml?: string;
}

/**
 * ルールID (または "ruleId::target") をキーとするフィクスチャマップ
 */
export const DOM_SIGNAL_FIXTURES: Record<string, DomSignalHtmlFixture> = {
  'spring-boot': {
    html: '<h1>Whitelabel Error Page</h1>',
  },
  'fastapi': {
    html: '',
    title: 'FastAPI - Swagger UI',
  },
  'spring-security': {
    html: '<form><input name="_csrf" value="csrf_token_value"></form>',
  },
  'react': {
    html: '<div data-reactroot=""></div>',
  },
  'nextjs': {
    html: '<script id="__NEXT_DATA__" type="application/json">{}</script>',
  },
  'vue': {
    html: '<div data-v-app=""></div>',
  },
  'vue::__nuxt': {
    html: '<div id="__nuxt"></div>',
  },
  'nuxtjs': {
    html: '<div id="__nuxt"></div>',
  },
  'angular': {
    html: '<div ng-version="17.0.0"></div>',
  },
  'angular::[_nghost-], [_ngcontent-], [ng-server-context]': {
    html: '<div _nghost-ng-c123="" ng-server-context="ssg"><span _ngcontent-ng-c123=""></span></div>',
  },
  'angularjs': {
    html: '<div ng-app="myApp"></div>',
  },
  'drupal': {
    html: '<div data-drupal-messages=""><script type="application/json" data-drupal-selector="drupal-settings-json">{}</script></div>',
  },
  'svelte': {
    html: '<div class="svelte-1abcde"></div>',
  },
  'bootstrap': {
    html: '<div class="container"></div>',
  },
  'alpine': {
    html: '<div x-data="{ count: 0 }"></div>',
  },
  'htmx': {
    html: '<button hx-get="/api/items">Click</button>',
  },
  'datatables': {
    html: '<table class="dataTable"></table>',
  },
  'tinymce': {
    html: '<div class="tox-tinymce"></div>',
  },
  // v1.8.7 T03（H6）で「CKEditor」（ID ckeditor）は dom のシグナルを持たなくなる（4 か 5 か分からない ckeditor.js だけ）。
  // 実装の前の到達性テストのために残す（実装の後は参照されない）
  'ckeditor': {
    html: '<div class="ck-editor"></div>',
  },
  // v1.8.7 T03（H6・§5.1）: CKEditor 4 の外枠（themedui.js の class 属性の形）と、CKEditor 5 の外枠（BoxedEditorUIView の class の形）
  'ckeditor4': {
    html: '<div id="cke_editor1" class="cke_1 cke cke_reset cke_chrome cke_editor_editor1 cke_ltr"></div>',
  },
  'ckeditor5': {
    html: '<div class="ck ck-reset ck-editor ck-rounded-corners" role="application"></div>',
  },
  'fontawesome': {
    html: '<i class="fa-solid fa-user"></i>',
  },
  'material-ui': {
    html: '<button class="MuiButton-root"></button>',
  },
  'astro': {
    html: '<astro-island></astro-island>',
  },
  'sveltekit': {
    html: '<div id="svelte"></div>',
  },
  'python-django': {
    html: '<input name="csrfmiddlewaretoken" value="dummy_csrf_token">',
  },
  'ruby-on-rails': {
    html: '<meta name="csrf-param" content="authenticity_token">',
  },
  'google-tag-manager': {
    html: '<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-XXXX"></iframe></noscript>',
  },
  'recaptcha': {
    html: '<div class="g-recaptcha"></div>',
  },
  'hcaptcha': {
    html: '<div class="h-captcha"></div>',
  },
  // v1.8.5 T02（H5・H6）: 国内 CMS の dom のシグナル。トークンの値は仮の文字列（検出は要素の有無だけを見る）
  'ec-cube': {
    html: '<meta name="eccube-csrf-token" content="dummy_csrf_token_value">',
  },
  'ec-cube::.ec-headerNav': {
    html: '<div class="ec-headerNav"><div class="ec-headerNav__item">ログイン</div></div>',
  },
  'movable-type': {
    html: '<form method="get" action="/cgi-bin/mt/mt-search.cgi"><input type="text" name="search"></form>',
  },
};

/**
 * ルールIDとtargetから対応するフィクスチャを取得するヘルパー関数
 */
export function getDomSignalFixture(ruleId: string, target: string): DomSignalHtmlFixture | undefined {
  const specificKey = `${ruleId}::${target}`;
  if (DOM_SIGNAL_FIXTURES[specificKey]) {
    return DOM_SIGNAL_FIXTURES[specificKey];
  }
  return DOM_SIGNAL_FIXTURES[ruleId];
}
