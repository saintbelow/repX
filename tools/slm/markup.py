"""Text from the HTML that Stack Exchange posts are written in."""
import html, re

def text_of(markup):
    """A post without its markup. Code keeps its line breaks."""
    t = re.sub(r"(?s)<(script|style).*?</\1>", "", markup)
    t = re.sub(r"</(p|pre|li|h\d|blockquote)>|<br ?/?>", "\n", t)
    t = html.unescape(re.sub(r"<[^<>]{1,300}>", "", t))
    return re.sub(r"\n{3,}", "\n\n", t).strip()
