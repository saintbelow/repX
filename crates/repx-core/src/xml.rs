//! A small XML reader for the files Ghidra describes languages and tests
//! in (`.ldefs`, `.pspec`, `.cspec`, pattern files, decompiler datatests).
//! Elements, attributes, text, CDATA and the five named and numeric
//! entities; comments, processing instructions and DOCTYPE are skipped.
//! No DTDs, namespaces or external entities. Input is untrusted: malformed
//! text is an error, never a panic, and nesting is limited.

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Node {
    Element(Element),
    Text(String),
}

/// How deep elements may nest.
const DEPTH: usize = 256;

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.0 == name)
            .map(|a| a.1.as_str())
    }

    /// Child elements.
    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// Child elements called `name`.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.elements().filter(move |e| e.name == name)
    }

    /// The first child element called `name`.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.elements().find(|e| e.name == name)
    }

    /// The text directly inside, joined.
    pub fn text(&self) -> String {
        self.children
            .iter()
            .filter_map(|n| match n {
                Node::Text(t) => Some(t.as_str()),
                Node::Element(_) => None,
            })
            .collect()
    }
}

struct Reader<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn err<T>(&self, what: &str) -> Result<T, String> {
        let line = self.b[..self.i.min(self.b.len())]
            .iter()
            .filter(|&&c| c == b'\n')
            .count()
            + 1;
        Err(format!("line {line}: {what}"))
    }

    fn starts(&self, p: &str) -> bool {
        self.b[self.i..].starts_with(p.as_bytes())
    }

    /// Skip past the next `end`.
    fn skip_to(&mut self, end: &str) -> Result<(), String> {
        match self.s[self.i..].find(end) {
            Some(k) => {
                self.i += k + end.len();
                Ok(())
            }
            None => self.err(&format!("no {end:?}")),
        }
    }

    fn space(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn name(&mut self) -> Result<String, String> {
        let start = self.i;
        while self.i < self.b.len()
            && !self.b[self.i].is_ascii_whitespace()
            && !b"/>=<\"'".contains(&self.b[self.i])
        {
            self.i += 1;
        }
        if self.i == start {
            return self.err("a name was expected");
        }
        Ok(self.s[start..self.i].to_string())
    }

    /// Comments, processing instructions and DOCTYPE, wherever they are.
    fn skip_misc(&mut self) -> Result<bool, String> {
        if self.starts("<!--") {
            self.skip_to("-->")?;
        } else if self.starts("<?") {
            self.skip_to("?>")?;
        } else if self.starts("<!DOCTYPE") || self.starts("<!doctype") {
            self.skip_to(">")?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn element(&mut self, depth: usize) -> Result<Element, String> {
        if depth > DEPTH {
            return self.err("elements nest too deeply");
        }
        self.i += 1; // <
        let mut e = Element {
            name: self.name()?,
            ..Element::default()
        };
        loop {
            self.space();
            match self.b.get(self.i) {
                Some(b'/') if self.b.get(self.i + 1) == Some(&b'>') => {
                    self.i += 2;
                    return Ok(e);
                }
                Some(b'>') => {
                    self.i += 1;
                    break;
                }
                Some(_) => {
                    let k = self.name()?;
                    self.space();
                    if self.b.get(self.i) != Some(&b'=') {
                        return self.err(&format!("{k} has no value"));
                    }
                    self.i += 1;
                    self.space();
                    let q = match self.b.get(self.i) {
                        Some(&q @ (b'"' | b'\'')) => q,
                        _ => return self.err("a quoted value was expected"),
                    };
                    self.i += 1;
                    let start = self.i;
                    while self.i < self.b.len() && self.b[self.i] != q {
                        self.i += 1;
                    }
                    if self.i >= self.b.len() {
                        return self.err("a value isn't closed");
                    }
                    let v = unescape(&self.s[start..self.i]).or_else(|w| self.err(&w))?;
                    self.i += 1;
                    e.attrs.push((k, v));
                }
                None => return self.err("the file ends inside a tag"),
            }
        }
        // Content.
        loop {
            if self.i >= self.b.len() {
                return self.err(&format!("<{}> isn't closed", e.name));
            }
            if self.starts("</") {
                self.i += 2;
                let n = self.name()?;
                if n != e.name {
                    return self.err(&format!("</{n}> closes <{}>", e.name));
                }
                self.space();
                if self.b.get(self.i) != Some(&b'>') {
                    return self.err("> was expected");
                }
                self.i += 1;
                return Ok(e);
            }
            if self.starts("<![CDATA[") {
                let start = self.i + 9;
                self.skip_to("]]>")?;
                e.children
                    .push(Node::Text(self.s[start..self.i - 3].to_string()));
                continue;
            }
            if self.skip_misc()? {
                continue;
            }
            if self.b[self.i] == b'<' {
                let c = self.element(depth + 1)?;
                e.children.push(Node::Element(c));
                continue;
            }
            let start = self.i;
            while self.i < self.b.len() && self.b[self.i] != b'<' {
                self.i += 1;
            }
            let t = unescape(&self.s[start..self.i]).or_else(|w| self.err(&w))?;
            if !t.trim().is_empty() {
                e.children.push(Node::Text(t));
            }
        }
    }
}

/// Replace the entities XML defines.
fn unescape(t: &str) -> Result<String, String> {
    if !t.contains('&') {
        return Ok(t.to_string());
    }
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(k) = rest.find('&') {
        out.push_str(&rest[..k]);
        rest = &rest[k + 1..];
        let end = rest.find(';').ok_or("an entity isn't closed")?;
        let name = &rest[..end];
        let c = match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = if let Some(h) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X"))
                {
                    u32::from_str_radix(h, 16).ok()
                } else if let Some(d) = name.strip_prefix('#') {
                    d.parse().ok()
                } else {
                    None
                };
                n.and_then(char::from_u32)
                    .ok_or_else(|| format!("&{name}; isn't an entity XML knows"))?
            }
        };
        out.push(c);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Read a document: its root element.
pub fn parse(text: &str) -> Result<Element, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut r = Reader {
        s: text,
        b: text.as_bytes(),
        i: 0,
    };
    loop {
        r.space();
        if r.i >= r.b.len() {
            return r.err("there is no element");
        }
        if !r.skip_misc()? {
            break;
        }
    }
    if r.b[r.i] != b'<' {
        return r.err("an element was expected");
    }
    let root = r.element(0)?;
    loop {
        r.space();
        if r.i >= r.b.len() {
            return Ok(root);
        }
        if !r.skip_misc()? {
            return r.err("there is more after the root element");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_ghidras_language_files_hold() {
        let x = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- x86 -->
<language_definitions>
  <language processor="x86" endian="little" size="64" variant="default" id="x86:LE:64:default">
    <description>Intel/AMD 64-bit x86 &amp; friends</description>
    <compiler name="gcc" spec="x86-64-gcc.cspec" id="gcc"/>
    <external_name tool="DWARF.register.mapping.file" name="x86-64.dwarf"/>
  </language>
</language_definitions>"#;
        let e = parse(x).unwrap();
        assert_eq!(e.name, "language_definitions");
        let l = e.child("language").unwrap();
        assert_eq!(l.attr("id"), Some("x86:LE:64:default"));
        assert_eq!(
            l.child("description").unwrap().text(),
            "Intel/AMD 64-bit x86 & friends"
        );
        assert_eq!(l.all("compiler").count(), 1);
        assert_eq!(
            parse("<a x='&#x41;&#66;'><![CDATA[<raw> & stuff]]></a>")
                .unwrap()
                .attr("x"),
            Some("AB")
        );
        assert_eq!(
            parse("<a><![CDATA[<raw> & stuff]]></a>").unwrap().text(),
            "<raw> & stuff"
        );
    }

    #[test]
    fn damaged_documents_are_errors() {
        for bad in [
            "",
            "text",
            "<a>",
            "<a></b>",
            "<a x=1/>",
            "<a x='1/>",
            "<a>&nope;</a>",
            "<a/><b/>",
            "<a><!-- </a>",
            "<",
            "<a x>",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let deep = "<a>".repeat(1000) + &"</a>".repeat(1000);
        assert!(parse(&deep).is_err());
        // Every truncation of a real document is an error or a document, never a panic.
        let doc =
            r#"<?xml version="1.0"?><p a="1" b='&lt;'><q>t&amp;x</q><![CDATA[z]]><!--c--></p>"#;
        for k in 0..doc.len() {
            if doc.is_char_boundary(k) {
                let _ = parse(&doc[..k]);
            }
        }
    }
}
