import { tagline, version } from "./meta";

/** Absolute public URL for this page, without a query string or hash. */
export function absolutePage(site: URL, pathname: string): string {
  const path = pathname.endsWith("/") ? pathname : `${pathname}/`;
  return new URL(path, site).href;
}

export function homeUrl(site: URL): string {
  return new URL(import.meta.env.BASE_URL, site).href;
}

export function shareImage(site: URL): string {
  return new URL(`${import.meta.env.BASE_URL}favicon.svg`, site).href;
}

export function sitemapUrl(site: URL): string {
  return new URL(`${import.meta.env.BASE_URL}sitemap-index.xml`, site).href;
}

export function structuredData(input: {
  home: string;
  canonical: string;
  title: string;
  description: string;
  image: string;
}): string {
  const data = {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "WebSite",
        "@id": `${input.home}#website`,
        name: "nosecrypto",
        url: input.home,
        description: tagline,
        inLanguage: "en",
      },
      {
        "@type": "SoftwareSourceCode",
        "@id": `${input.home}#software`,
        name: "nosecrypto",
        description: tagline,
        url: input.home,
        codeRepository: "https://github.com/dbrrt/nosecrypto",
        programmingLanguage: { "@type": "ComputerLanguage", name: "TypeScript" },
        license: "https://opensource.org/licenses/MIT",
        version,
        image: input.image,
      },
      {
        "@type": "WebPage",
        "@id": `${input.canonical}#webpage`,
        url: input.canonical,
        name: input.title,
        description: input.description,
        isPartOf: { "@id": `${input.home}#website` },
        about: { "@id": `${input.home}#software` },
        inLanguage: "en",
        primaryImageOfPage: { "@type": "ImageObject", url: input.image },
      },
    ],
  };
  return JSON.stringify(data).replaceAll("<", "\\u003c");
}
