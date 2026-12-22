import { describe, expect, it } from "vitest";
import { blockCssUrls, isInlineUrl } from "./css-urls";

describe("blockCssUrls", () => {
    it.each([
        ["a{background:url(https://e.example/x)}", 'a{background:url("data:,")}'],
        ["a{background:url( /x )}", 'a{background:url( "data:,")}'],
        ["a{background:url('/x')}", 'a{background:url("data:,")}'],
        ["a{background:URL(\n\"/x\" )}", 'a{background:URL(\n"data:,")}'.replace('"data:,"', '"data:," ')],
        ["a{background:url()}", 'a{background:url("data:,")}'],
        // Unclosed: the browser closes them.
        ["a{background:url(/x", 'a{background:url("data:,"'],
        ["a{background:url('/x", 'a{background:url("data:,"'],
        // Escapes.
        ["a{background:\\75 rl(/x)}", 'a{background:\\75 rl("data:,")}'],
        ["a{background:\\000075\r\nr\\l(/x)}", 'a{background:\\000075\r\nr\\l("data:,")}'],
        ["a{background:url(/\\)x)}", 'a{background:url("data:,")}'],
        ["a{background:url('/\\'x')}", 'a{background:url("data:,")}'],
        ["a{background:url('/\\\nx')}", 'a{background:url("data:,")}'],
        // A name begins after these.
        ["a{b:1.url(/x)}", 'a{b:1.url("data:,")}'],
        ["a{b:5%url(/x)}", 'a{b:5%url("data:,")}'],
        ["<!--url(/x)", '<!--url("data:,")'],
        ["-->url(/x)", '-->url("data:,")'],
        ["/**/url(/x)", '/**/url("data:,")'],
        ["'a\nurl(/x)", '\'a\nurl("data:,")'],
        // After what is no function named url.
        ["#url(a'b) ' ;y:url(/x) '", "#url(a'b) ' ;y:url(\"data:,\") '"],
        ["@url(a'b) ' ;y:url(/x) '", "@url(a'b) ' ;y:url(\"data:,\") '"],
        ["1url(a'b) ' ;y:url(/x) '", "1url(a'b) ' ;y:url(\"data:,\") '"],
        ["-1url(a'b) ' ;y:url(/x) '", "-1url(a'b) ' ;y:url(\"data:,\") '"],
        // Several.
        ["a:url(/x),url(#g),url(/y)", 'a:url("data:,"),url(#g),url("data:,")'],
        // Strings are URLs in these.
        ["a:image-set('/x' 1x)", "a:blocked('/x' 1x)"],
        ["a:-webkit-image-set(var(--x) 1x)", "a:blocked(var(--x) 1x)"],
        ["a:SRC('/x')", "a:blocked('/x')"],
    ])("blocks %j", (css, expected) => {
        expect(blockCssUrls(css)).toBe(expected);
    });

    it.each([
        "",
        "a{color:red}",
        "a{width:calc(1px + 2px);background:rgb(0 0 0)}",
        "a{background:url(data:image/png;base64,iVBO)}",
        "a{background:url( ' DA\\\nTA:image/png,x' )}",
        "a{fill:url(#g)}",
        "a{fill:url(\\#g)}",
        "a::after{content:'url(/x)'}",
        "a::after{content:\"\\\"url(/x)\"}",
        "/* url(/x) */a{}",
        "/* url(/x)",
        "a{b:myurl(/x)}",
        "a{b:url-prefix(/x)}",
        "a{b:url (/x)}",
        "\\",
    ])("keeps %j", (css) => {
        expect(blockCssUrls(css)).toBe(css);
    });

    it.each([
        ["url(", "url(".repeat(250_000)],
        ["url( ", "url( ".repeat(200_000)],
        ["quotes", "\"'".repeat(500_000) + "("],
        ["backslashes", "(" + "\\".repeat(1_000_001)],
        ["comments", "(" + "/*".repeat(500_000)],
        ["escaped names", "(" + "\\61 ".repeat(250_000)],
        ["a data: URL", `url(data:image/png,${"\n".repeat(1_000_000)})`],
    ])("reads a long run of %s in linear time", (_, css) => {
        const start = performance.now();
        blockCssUrls(css);
        expect(performance.now() - start).toBeLessThan(1000);
    });
});

describe("isInlineUrl", () => {
    it.each([
        ["data:,x", true], ["#x", true], [" \u0001DATA:,", true], ["da\nta:,", true],
        ["", false], ["/x", false], ["https://e.example/", false], ["xdata:", false], ["blob:x", false],
    ])("%j: %s", (url, expected) => {
        expect(isInlineUrl(url)).toBe(expected);
    });
});
