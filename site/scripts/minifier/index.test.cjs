const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const test = require('node:test');

const fromCore = createRequire(require.resolve('@docusaurus/core/package.json'));

for (const consumer of ['@docusaurus/bundler', 'html-webpack-plugin']) {
  test(`${consumer} can minify HTML through its CommonJS dependency`, async () => {
    const load = createRequire(fromCore.resolve(consumer + '/package.json'));
    const { minify } = load('html-minifier-terser');
    const html = await minify(
      '<!--keep--><p title="">Demo</p><script type="text/javascript">const x = 1;</script>',
      {
        removeComments: false,
        removeEmptyAttributes: false,
        removeScriptTypeAttributes: true,
        removeStyleLinkTypeAttributes: true,
        minifyJS: true,
      },
    );
    assert.match(html, /<!--keep--><p title="">Demo<\/p>/);
    assert.match(html, /<script>const x=1;?<\/script>/);
  });
}
