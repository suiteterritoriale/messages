import { describe, expect, it } from "vitest";
import { imageNode } from "./image";

describe("imageNode", () => {
    const doc = () => document.implementation.createHTMLDocument("");

    it("uses the blob URL of a known cid", () => {
        const image = imageNode(doc(), "image/png", "iVBO", "c1", new Map([["c1", "blob:x"]]))!;
        expect(image.getAttribute("src")).toBe("blob:x");
    });

    it("uses the content when the cid is unknown or missing", () => {
        for (const cid of ["unknown", undefined, ""]) {
            const image = imageNode(doc(), "image/gif", "R0lG", cid, new Map([["c1", "blob:x"]]))!;
            expect(image.getAttribute("src")).toBe("data:image/gif;base64,R0lG");
        }
    });

    it("gives nothing with neither a known cid nor content", () => {
        expect(imageNode(doc(), "image/png", "", undefined, new Map())).toBeNull();
        expect(imageNode(doc(), "image/png", "", "c1", new Map())).toBeNull();
    });

    it("gives a lazy image with an empty alt, in the given document", () => {
        const owner = doc();
        const image = imageNode(owner, "image/png", "iVBO", undefined, new Map())!;
        expect(image.ownerDocument).toBe(owner);
        expect(image.localName).toBe("img");
        expect(image.getAttributeNames().sort()).toEqual(["alt", "loading", "src"]);
        expect(image.getAttribute("loading")).toBe("lazy");
        expect(image.getAttribute("alt")).toBe("");
    });

    it.each([
        ['image/png" onerror="alert(1)', "iVBO"],
        ["image/png", '"><script>alert(1)</script>'],
        ["image/png><img src=x onerror=alert(1)>", "x"],
    ])("keeps a type %j and content %j in its src", (type, content) => {
        const image = imageNode(doc(), type, content, undefined, new Map())!;
        expect(image.getAttributeNames().sort()).toEqual(["alt", "loading", "src"]);
        expect(image.getAttribute("src")).toBe(`data:${type};base64,${content}`);
        expect(image.childNodes.length).toBe(0);
    });
});
