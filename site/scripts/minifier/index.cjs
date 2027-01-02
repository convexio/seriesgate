// Docusaurus and html-webpack-plugin require a CommonJS entry point.
// HTML Minifier 5 is ESM-only and combines the old type attribute options.
exports.minify = async (html, options = {}) => {
  const { minify } = await import('html-minifier');
  const { removeScriptTypeAttributes, removeStyleLinkTypeAttributes, ...rest } = options;
  return minify(html, {
    ...rest,
    removeDefaultTypeAttributes: Boolean(removeScriptTypeAttributes && removeStyleLinkTypeAttributes),
  });
};
