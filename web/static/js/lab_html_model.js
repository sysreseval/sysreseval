// What a page keeps of the markup a pool host wrote: the texts of a lab (the README of a
// directory of labs, the course, the questions, the texts of the forms, the hints), which the
// agent of the host renders from markdown that keeps raw HTML, and the drawing of the schema,
// SVG that graphviz writes on the host.  A host is not trusted with the pages of the site: none
// of that markup is inserted as it comes.  lab_html.js parses it in a document that runs and
// loads nothing and builds new nodes from the tables and the rules of this file, which has no
// DOM: an element is kept only when it is listed here, an attribute only with the value its
// rule gives back.  Nothing is ever taken out of a text to make it safe: what is not rebuilt is
// not there.
//
// The texts.  HTML_ELEMENTS: what markdown writes, and the inline marks a lab may use, each with
// the attributes of its own; every kept element may also have id, class, style and title.  The
// elements of HTML_DROPPED go with what they hold (their content is no text of the lab: a
// script, a style sheet, the fallback of a frame).  Any other element is left out and its
// content kept, as a browser shows a tag it does not know: the placeholder <interface> a lab
// wrote outside a code span, and also <form>, <base>, <meta>, <link>, <input>, <button>.
// These are the elements of HTML: an element of another namespace (<svg>, <math> and all they
// hold) is no element of a text, and lab_html.js leaves it out with its content whatever its name.
//   id     letters, digits, _ . - (64 at most), given the prefix ID_PREFIX, and a link to a
//          fragment the same prefix: the anchors and the table of contents of a course work,
//          and no id of a text is an id of the page
//   class  instructor, lab-hint (the fragments the agent colours) and language-<name> (a fenced
//          code block); no class of the style sheets of the site
//   style  color, background-color (a name or #hex: the colours of those fragments) and
//          text-align (an aligned table column); no other declaration
//   href   a fragment, or an absolute http: / https: address
//   src    of an image: a data: URI of a PNG, JPEG, GIF or WebP picture (nothing is fetched)
//
// The drawing.  SVG_ELEMENTS: the shapes, texts and images graphviz writes, in the SVG
// namespace, with their geometry and paint; a paint is a colour, never a reference (url(...));
// an image is a data: URI of an SVG or PNG icon; no style, no script, no link, no reference to
// another element.  An element that is not listed goes with what it holds.

export const ID_PREFIX = 'labtext-';

const NO_ATTRIBUTE = [];
const HTML_GLOBAL_ATTRIBUTES = ['id', 'class', 'style', 'title'];

const HTML_ELEMENTS = new Map([
  ['a', ['href']], ['abbr', NO_ATTRIBUTE], ['b', NO_ATTRIBUTE], ['blockquote', NO_ATTRIBUTE], ['br', NO_ATTRIBUTE],
  ['caption', NO_ATTRIBUTE], ['cite', NO_ATTRIBUTE], ['code', NO_ATTRIBUTE], ['dd', NO_ATTRIBUTE],
  ['del', NO_ATTRIBUTE], ['details', ['open']], ['div', NO_ATTRIBUTE], ['dl', NO_ATTRIBUTE], ['dt', NO_ATTRIBUTE],
  ['em', NO_ATTRIBUTE], ['h1', NO_ATTRIBUTE], ['h2', NO_ATTRIBUTE], ['h3', NO_ATTRIBUTE], ['h4', NO_ATTRIBUTE],
  ['h5', NO_ATTRIBUTE], ['h6', NO_ATTRIBUTE], ['hr', NO_ATTRIBUTE], ['i', NO_ATTRIBUTE],
  ['img', ['src', 'alt', 'width', 'height']], ['ins', NO_ATTRIBUTE], ['kbd', NO_ATTRIBUTE], ['li', ['value']],
  ['mark', NO_ATTRIBUTE], ['ol', ['start', 'reversed', 'type']], ['p', NO_ATTRIBUTE], ['pre', NO_ATTRIBUTE],
  ['q', NO_ATTRIBUTE], ['s', NO_ATTRIBUTE], ['samp', NO_ATTRIBUTE], ['small', NO_ATTRIBUTE],
  ['span', NO_ATTRIBUTE], ['strong', NO_ATTRIBUTE], ['sub', NO_ATTRIBUTE], ['summary', NO_ATTRIBUTE],
  ['sup', NO_ATTRIBUTE], ['table', NO_ATTRIBUTE], ['tbody', NO_ATTRIBUTE], ['td', ['colspan', 'rowspan']],
  ['tfoot', NO_ATTRIBUTE], ['th', ['colspan', 'rowspan', 'scope']], ['thead', NO_ATTRIBUTE], ['tr', NO_ATTRIBUTE],
  ['u', NO_ATTRIBUTE], ['ul', NO_ATTRIBUTE], ['var', NO_ATTRIBUTE],
]);

const HTML_DROPPED = new Set([
  'script', 'style', 'template', 'title', 'head', 'textarea', 'select', 'option', 'optgroup', 'datalist',
  'noscript', 'noembed', 'noframes', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'audio',
  'video', 'canvas', 'map', 'area',
]);

const PAINT = ['fill', 'stroke', 'stroke-width', 'stroke-dasharray', 'fill-opacity', 'stroke-opacity'];

const SVG_ELEMENTS = new Map([
  ['svg', ['width', 'height', 'viewBox', 'preserveAspectRatio']],
  ['g', ['id', 'class', 'transform']],
  ['title', NO_ATTRIBUTE],
  ['path', ['d'].concat(PAINT)],
  ['polygon', ['points'].concat(PAINT)],
  ['polyline', ['points'].concat(PAINT)],
  ['ellipse', ['cx', 'cy', 'rx', 'ry'].concat(PAINT)],
  ['text', ['x', 'y', 'text-anchor', 'font-family', 'font-size', 'font-weight', 'font-style', 'fill',
            'text-decoration', 'xml:space']],
  ['image', ['xlink:href', 'href', 'x', 'y', 'width', 'height', 'preserveAspectRatio']],
]);

// The attributes of its own an element of a text keeps (an array, empty for most), or null for
// an element that is not kept.
export function htmlAttributes(tag) {
  return HTML_ELEMENTS.has(tag) ? HTML_ELEMENTS.get(tag) : null;
}

// Whether an element of a text that is not kept goes with its content (otherwise the content
// stays in its place).
export function htmlDropped(tag) {
  return HTML_DROPPED.has(tag);
}

// The same for an element of the drawing: its attributes, or null (it goes with its content).
export function svgAttributes(tag) {
  return SVG_ELEMENTS.has(tag) ? SVG_ELEMENTS.get(tag) : null;
}

const ID = /^[A-Za-z0-9_.-]{1,64}$/;
const HTTP_ADDRESS = new RegExp(
  '^https?://'
  + '(?:[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.?|\\[[0-9A-Fa-f:.]+\\])'      // a host name or [an IPv6 address]
  + '(?::[0-9]{1,5})?'
  + '(?:[/?#][^\\s\\u0000-\\u001f\\u007f]*)?$', 'i');
const PICTURE = /^data:image\/(?:png|jpeg|gif|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const ICON = /^data:image\/(?:svg\+xml|png);base64,[A-Za-z0-9+/]+={0,2}$/;
const KEPT_CLASS = /^(?:instructor|lab-hint|language-[A-Za-z0-9_+#.-]{1,40})$/;
const DECLARATION = /^\s*([A-Za-z-]+)\s*:\s*(\S+)\s*$/;
const COLOUR = /^(?:#[0-9A-Fa-f]{3,8}|[A-Za-z]{1,32})$/;
const ALIGNMENT = /^(?:left|right|center|justify|start|end)$/;
const SMALL_INTEGER = /^[0-9]{1,4}$/;
const TEXT_LIMIT = 1000;        // the title of an element, the text in place of a picture

// The id of an element of a text or of the drawing, with the prefix; null for one that is not
// kept.
export function cleanId(value) {
  return typeof value === 'string' && ID.test(value) ? ID_PREFIX + value : null;
}

// The target of a link: a fragment (as cleanId gives the id it points to) or an absolute
// http(s) address, else null (the link is drawn without a target).
export function cleanHref(value) {
  if (typeof value !== 'string') {
    return null;
  }
  if (value.charAt(0) === '#') {
    const id = cleanId(value.slice(1));
    return id === null ? null : '#' + id;
  }
  return HTTP_ADDRESS.test(value) ? value : null;
}

// The source of a picture of a text: a data: URI of a raster picture, else null.
export function cleanImageSource(value) {
  return typeof value === 'string' && PICTURE.test(value) ? value : null;
}

// The classes kept of a class attribute (the text as it came when it keeps them all), null when
// none is.
export function cleanClass(value) {
  if (typeof value !== 'string') {
    return null;
  }
  const words = value.split(/\s+/).filter((word) => word);
  const kept = words.filter((word) => KEPT_CLASS.test(word));
  if (!kept.length) {
    return null;
  }
  return kept.length === words.length ? value : kept.join(' ');
}

function declarationKept(property, value) {
  if (property === 'color' || property === 'background-color') {
    return COLOUR.test(value);
  }
  return property === 'text-align' && ALIGNMENT.test(value);
}

// The declarations kept of a style attribute (the text as it came when it keeps them all), null
// when none is.  A declaration is `property: value` with one of the three properties and a
// plain value: no function, no address, no !important.
export function cleanStyle(value) {
  if (typeof value !== 'string') {
    return null;
  }
  const kept = [];
  let all = true;
  for (const piece of value.split(';')) {
    if (!piece.trim()) {
      continue;
    }
    const found = DECLARATION.exec(piece);
    const property = found ? found[1].toLowerCase() : '';
    if (found && declarationKept(property, found[2])) {
      kept.push(property + ':' + found[2]);
    } else {
      all = false;
    }
  }
  if (!kept.length) {
    return null;
  }
  return all ? value : kept.join(';');
}

// The value an attribute of a kept element of a text gets (tag and name in lower case, as the
// HTML parser gives them), null for an attribute that is not kept.
export function cleanHtmlAttribute(tag, name, value) {
  if (typeof value !== 'string') {
    return null;
  }
  const own = htmlAttributes(tag);
  if (own === null || (HTML_GLOBAL_ATTRIBUTES.indexOf(name) < 0 && own.indexOf(name) < 0)) {
    return null;
  }
  switch (name) {
    case 'id':
      return cleanId(value);
    case 'class':
      return cleanClass(value);
    case 'style':
      return cleanStyle(value);
    case 'title':
    case 'alt':
      return value.length <= TEXT_LIMIT ? value : null;
    case 'href':
      return cleanHref(value);
    case 'src':
      return cleanImageSource(value);
    case 'open':
    case 'reversed':
      return '';
    case 'type':
      return /^[1aAiI]$/.test(value) ? value : null;
    case 'scope':
      return /^(?:row|col|rowgroup|colgroup)$/.test(value) ? value : null;
    default:        // width, height, colspan, rowspan, start, value
      return SMALL_INTEGER.test(value) ? value : null;
  }
}

const NUMBER = /^-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)$/;
const LENGTH = /^(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:px|pt)?$/;
const NUMBERS = /^[-+0-9eE., \t\r\n]{1,100000}$/;
const PATH_DATA = /^[MmLlHhVvCcSsQqTtAaZz0-9eE.,+\- \t\r\n]{1,100000}$/;
const VIEW_BOX = /^-?[0-9.]+[ ,]+-?[0-9.]+[ ,]+[0-9.]+[ ,]+[0-9.]+$/;
const TRANSFORM = /^(?:(?:scale|rotate|translate|matrix)\([-+0-9eE., ]{1,200}\)\s*){1,8}$/;
const PAINT_COLOUR = /^(?:none|#[0-9A-Fa-f]{3,8}|[A-Za-z]{1,32})$/;
const FONT_FAMILY = /^[A-Za-z0-9 ,-]{1,100}$/;
const ASPECT_RATIO = /^(?:none|x(?:Min|Mid|Max)Y(?:Min|Mid|Max))(?: (?:meet|slice))?$/;
const SVG_CLASS = /^(?:graph|node|edge|cluster)$/;

const SVG_RULES = new Map([
  ['id', cleanId],
  ['class', (value) => (SVG_CLASS.test(value) ? value : null)],
  ['transform', (value) => (TRANSFORM.test(value) ? value : null)],
  ['viewBox', (value) => (VIEW_BOX.test(value) ? value : null)],
  ['preserveAspectRatio', (value) => (ASPECT_RATIO.test(value) ? value : null)],
  ['d', (value) => (PATH_DATA.test(value) ? value : null)],
  ['points', (value) => (NUMBERS.test(value) ? value : null)],
  ['stroke-dasharray', (value) => (value.length <= 100 && NUMBERS.test(value) ? value : null)],
  ['fill', (value) => (PAINT_COLOUR.test(value) ? value : null)],
  ['stroke', (value) => (PAINT_COLOUR.test(value) ? value : null)],
  ['text-anchor', (value) => (/^(?:start|middle|end)$/.test(value) ? value : null)],
  ['font-family', (value) => (FONT_FAMILY.test(value) ? value : null)],
  ['font-weight', (value) => (/^(?:normal|bold|[1-9]00)$/.test(value) ? value : null)],
  ['font-style', (value) => (/^(?:normal|italic|oblique)$/.test(value) ? value : null)],
  ['text-decoration', (value) => (/^(?:underline|overline|line-through)$/.test(value) ? value : null)],
  ['xml:space', (value) => (/^(?:preserve|default)$/.test(value) ? value : null)],
  ['xlink:href', (value) => (ICON.test(value) ? value : null)],
  ['href', (value) => (ICON.test(value) ? value : null)],
  ['width', (value) => (LENGTH.test(value) ? value : null)],
  ['height', (value) => (LENGTH.test(value) ? value : null)],
]);

// The value an attribute of a kept element of the drawing gets, null for one that is not kept.
// name: the name of the attribute as the SVG is written ('viewBox', 'xlink:href', 'xml:space').
// What has no rule of its own above is a number: a coordinate, a radius, a size, an opacity.
export function cleanSvgAttribute(tag, name, value) {
  if (typeof value !== 'string') {
    return null;
  }
  const own = svgAttributes(tag);
  if (own === null || own.indexOf(name) < 0) {
    return null;
  }
  const rule = SVG_RULES.get(name);
  if (rule) {
    return rule(value);
  }
  return NUMBER.test(value) ? value : null;
}
