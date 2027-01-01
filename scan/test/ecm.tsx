// Each "ruleid" line must be found, each "ok" line must not. Checked by test_scan.py. This code never runs.
declare const html: string;
declare const jsonLd: string;
declare function Box(props: object): null;

// ruleid: ecm-react-raw-html
export const attribute = <div dangerouslySetInnerHTML={{ __html: html }} />;

export const attributeOnItsOwnLine = (
  <section
    className="description"
    // ruleid: ecm-react-raw-html
    dangerouslySetInnerHTML={{ __html: html }}
  ></section>
);

// ruleid: ecm-react-raw-html
const props = { id: 'x', dangerouslySetInnerHTML: { __html: html } };
export const spread = <Box {...props} />;

// ruleid: ecm-react-raw-html
export const quotedKey = <Box {...{ 'dangerouslySetInnerHTML': { __html: html } }} />;

// ruleid: ecm-react-raw-html
export const computedKey = { ['dangerouslySetInnerHTML']: { __html: html } };

// ruleid: ecm-react-raw-html
React.createElement('div', { dangerouslySetInnerHTML: { __html: html } });

const later: any = {};
// ruleid: ecm-react-raw-html
later.dangerouslySetInnerHTML = { __html: html };
// ruleid: ecm-react-raw-html
later['dangerouslySetInnerHTML'] = { __html: html };

const dangerouslySetInnerHTML = { __html: html };
// ruleid: ecm-react-raw-html
export const shorthand = { id: 'x', dangerouslySetInnerHTML };

// ok: ecm-react-raw-html
export const text = 'Never use dangerouslySetInnerHTML={{ __html: html }} here';
// ok: ecm-react-raw-html
export const list = ['dangerouslySetInnerHTML'];
// ok: ecm-react-raw-html
export const shown = <p title="dangerouslySetInnerHTML">dangerouslySetInnerHTML: {html}</p>;
// ok: ecm-react-raw-html, this comment names dangerouslySetInnerHTML={{ __html: html }} too

export const reviewed = (
  <script
    type="application/ld+json"
    dangerouslySetInnerHTML={{ __html: jsonLd }} // nosemgrep: ecm-react-raw-html - jsonLd has every < escaped
  />
);
export const reviewedObject = {
  dangerouslySetInnerHTML: { __html: jsonLd }, // nosemgrep: ecm-react-raw-html - jsonLd has every < escaped
};
export const otherRule = {
  // ruleid: ecm-react-raw-html
  dangerouslySetInnerHTML: { __html: jsonLd }, // nosemgrep: ecm-ts-injection - names another rule
};
