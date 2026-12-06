# URL verification log (2026-12-06)

69 distinct URLs (incl. product home pages) were fetched on 2026-12-06 after cleanup. 63 returned HTTP 200 to curl. The rest were checked a different way:

| URL | curl | Verified via |
| --- | --- | --- |
| `https://www.mitel.com/use-cases/healthcare` | 403 | WebFetch (page text read; names MiCollab at a health and social care trust) |
| `https://www.mitel.com/products/electronic-healthcare-record-ehr-integrated-solutions` | 403 | WebFetch (EHR screen pop: demographics, appointments, prescriptions, billing; MiCollab) |
| `https://www.cisco.com/c/en/us/products/unified-communications/broadworks/index.html` | 403 | WebFetch (hosted by service-provider partners) |
| `https://community.sap.com/t5/additional-blog-posts-by-sap/get-unique-business-advantages-no-products/ba-p/13012018` | 403 | WebFetch |
| `https://www.casestudies.com/company/optimizely/case-study/missguided-experiments-to-make-bold-business-decisions` | 429 | WebFetch |
| `https://www.casestudies.com/company/optimizely/case-study/accelerating-innovation-for-onemain-financial` | 429 | WebFetch |

Dropped because they did not load or could not be verified: Juniper T-Mobile and Meesho case-study PDFs (404), Lanner solution brief (403, WebFetch timeout), HHS HC3 Akira alert (loads, but names ESXi not vCenter; unused), VMware Baystate page (JS-only), Children's Hospital Central California PDF (blocked), Turlock USD blog (no product text), yumpu Basell copy (blocked), monai.io/label.html and vendor home pages for Cisco, Mitel, SAP, Juniper, Rejetto (blocked or redirect loop).

Page-text keyword checks were done on the pages that carry product/sector claims (product named and sector or data term present).
