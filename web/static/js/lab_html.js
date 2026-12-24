// The one place where a page turns markup written by a pool host into nodes: the texts of a lab
// (setLabHtml) and the drawing of its schema (labSvg).  A host is not trusted with the pages of
// the site (lab_html_model.js says what is kept, and why).
//
// The markup is parsed in a document of its own, which has no window: nothing of it runs and
// nothing is fetched while it is there (a script, an image, an event handler, a style sheet; the
// same text set in an element of the page would already load its images and run their
// handlers).  That tree is then read, never moved: for each node the rules keep, a NEW node is
// made in the page, with the attributes the rules give back, one by one.  No text is written
// back to markup and parsed again, so nothing depends on how a browser would read it a second
// time, and a node the rules do not know cannot be in the page: there is no code path that
// makes one.
//
// The tree is walked with a TreeWalker and read with the getters and the methods of the DOM
// itself, never by a property of a parsed node: a <form> answers `form.attributes` or
// `form.firstChild` with its own field of that name, and a document with its image of that name.
//
// No other module of the pages sets innerHTML, calls DOMParser or imports a node: a test of the
// sources says so.

import {htmlAttributes, htmlDropped, svgAttributes, cleanHtmlAttribute, cleanSvgAttribute} from './lab_html_model.js';

const XHTML = 'http://www.w3.org/1999/xhtml';
const SVG = 'http://www.w3.org/2000/svg';
const XLINK = 'http://www.w3.org/1999/xlink';
const XML = 'http://www.w3.org/XML/1998/namespace';

const ELEMENT = 1;
const TEXT = 3;
const CDATA = 4;
const EVERY_NODE = 0xFFFFFFFF;      // NodeFilter.SHOW_ALL

function getter(prototype, name) {
  return Object.getOwnPropertyDescriptor(prototype, name).get;
}

// The getters and the methods of the DOM the parsed trees are read with, taken at the first use:
// a module that imports this one is also loaded where there is no DOM (the tests of the pure
// functions of the pages).
let own = null;
function dom() {
  if (own === null) {
    own = {
      nodeType: getter(Node.prototype, 'nodeType'),
      namespace: getter(Element.prototype, 'namespaceURI'),
      localName: getter(Element.prototype, 'localName'),
      attributes: getter(Element.prototype, 'attributes'),
      data: getter(CharacterData.prototype, 'data'),
      root: getter(Document.prototype, 'documentElement'),
      walker: Document.prototype.createTreeWalker,
    };
  }
  return own;
}

// Build in `target` what `convert` keeps of the nodes under `root` (a node of the parsed
// document `parsed`), in their order.  convert(node, parent) puts in `parent` the node it makes
// of `node`, if any, and answers where the children of `node` go: the node it made, `parent`
// itself (the element is left out, its content stays) or null (the node goes with its content).
function rebuild(parsed, root, target, convert) {
  const walker = dom().walker.call(parsed, root, EVERY_NODE);
  const parents = [target];
  let node = walker.firstChild();
  while (node) {
    const into = convert(node, parents[parents.length - 1]);
    if (into && walker.firstChild()) {
      parents.push(into);
      node = walker.currentNode;
      continue;
    }
    for (;;) {
      node = walker.nextSibling();
      if (node || parents.length === 1) {
        break;
      }
      walker.parentNode();
      parents.pop();
    }
  }
}

function addText(node, parent) {
  parent.append(document.createTextNode(dom().data.call(node)));
}

function htmlNode(node, parent) {
  const type = dom().nodeType.call(node);
  if (type === TEXT) {
    addText(node, parent);
    return null;
  }
  if (type !== ELEMENT || dom().namespace.call(node) !== XHTML) {
    return null;          // a comment; an <svg> or a <math> with all it holds
  }
  const tag = dom().localName.call(node);
  if (htmlAttributes(tag) === null) {
    return htmlDropped(tag) ? null : parent;
  }
  const made = document.createElement(tag);
  for (const attribute of Array.from(dom().attributes.call(node))) {
    const value = cleanHtmlAttribute(tag, attribute.name, attribute.value);
    if (value !== null) {
      made.setAttribute(attribute.name, value);
    }
  }
  parent.append(made);
  return made;
}

// Show in `element` the text of a lab the agent of its host rendered (`html`): what
// lab_html_model.js keeps of it, in place of what the element held.
export function setLabHtml(element, html) {
  const parsed = document.implementation.createHTMLDocument('');
  const box = parsed.createElement('div');
  box.innerHTML = typeof html === 'string' ? html : '';
  const kept = document.createDocumentFragment();
  rebuild(parsed, box, kept, htmlNode);
  kept.normalize();
  element.textContent = '';
  element.append(kept);
}

// The name the rules know an attribute of the drawing by, and the namespace it is set in; null
// for an attribute of another namespace (the xmlns declarations among them).
function svgAttributeName(attribute) {
  const namespace = attribute.namespaceURI;
  if (namespace === null) {
    return [attribute.localName, null];
  }
  if (namespace === XLINK && attribute.localName === 'href') {
    return ['xlink:href', XLINK];
  }
  if (namespace === XML && attribute.localName === 'space') {
    return ['xml:space', XML];
  }
  return null;
}

function svgElement(node) {
  const tag = dom().localName.call(node);
  if (dom().namespace.call(node) !== SVG || svgAttributes(tag) === null) {
    return null;
  }
  const made = document.createElementNS(SVG, tag);
  for (const attribute of Array.from(dom().attributes.call(node))) {
    const named = svgAttributeName(attribute);
    const value = named === null ? null : cleanSvgAttribute(tag, named[0], attribute.value);
    if (value !== null) {
      made.setAttributeNS(named[1], named[0], value);
    }
  }
  return made;
}

function svgNode(node, parent) {
  const type = dom().nodeType.call(node);
  if (type === TEXT || type === CDATA) {
    addText(node, parent);
    return null;
  }
  const made = type === ELEMENT ? svgElement(node) : null;
  if (made !== null) {
    parent.append(made);
  }
  return made;
}

// The drawing of a schema as the agent of its host sent it (`text`, an SVG document): a new
// <svg> element of the page with what lab_html_model.js keeps of it.  Throws when the text is
// no SVG document: one that does not parse has another root than an <svg> (measured: Chrome
// answers a page that tells the error, with what it read of the drawing inside; Firefox a
// document whose root is the error).
export function labSvg(text) {
  const parsed = new DOMParser().parseFromString(typeof text === 'string' ? text : '', 'image/svg+xml');
  const root = dom().root.call(parsed);
  const made = root && dom().localName.call(root) === 'svg' ? svgElement(root) : null;
  if (made === null) {
    throw new Error('not an SVG document');
  }
  rebuild(parsed, root, made, svgNode);
  return made;
}
