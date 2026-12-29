// Bookshelf: Randy and Lisa's home book collection.
//
// One Cloudflare Worker serves the page, the shelf API, and the
// installable-app files (manifest, service worker, icon). Data lives
// in the D1 database "bookshelf" (binding DB). Books are loaded by an
// import job, not through this app. The app only reads them and
// records read marks, star ratings, reader labels, title and author
// edits, and custom lists.
//
// The page is unlisted on purpose: it is never linked or indexed, it
// asks search engines to stay away, and once the SITE_PASSCODE secret
// is set, the first visit from a device needs the passcode. A correct
// code earns the device a remembered token, so the code is only
// entered once per device. Until the secret is set the gate is
// inactive and the site is open, so setting the secret is what
// switches the gate on.
//
// Secrets: SITE_PASSCODE is a Worker secret, never in code.
// HARDCOVER_API_KEY and GOOGLE_BOOKS_API_KEY are optional Worker
// secrets for the book refresh and the nightly cover fill. When
// either is missing its source is skipped, never failed: a missing
// secret, a 429, or no match moves on to the next source.

function jsonResponse(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text)
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function ipHash(request) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const day = new Date().toISOString().slice(0, 10);
  return sha256Hex(ip + "|" + day + "|bookshelf");
}

async function readJson(request) {
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > 20000) return null;
  try {
    return await request.json();
  } catch (err) {
    return null;
  }
}

// Passcode gate: the first visit from a device shows a code box
// instead of the shelves. The code lives as the SITE_PASSCODE
// secret, never in code. A correct code earns the device a random
// token; the cookie holds the token, never the code, and only the
// token's hash is stored (device_tokens, one year). Until the secret
// is set the gate is inactive and the site behaves as an open page,
// so setting the secret is what switches the gate on. The cookie name
// differs from the Watch List gate on purpose, so the two gates stay
// independent.
const GATE_COOKIE = "bs_auth";
const GATE_MAX_AGE = 365 * 24 * 60 * 60; // one year, in seconds

function gateActive(env) {
  return Boolean(env.SITE_PASSCODE);
}

function parseCookies(request) {
  const out = {};
  const header = request.headers.get("Cookie") || "";
  header.split(";").forEach(function (part) {
    const at = part.indexOf("=");
    if (at > 0) out[part.slice(0, at).trim()] = part.slice(at + 1).trim();
  });
  return out;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function gateUnlocked(env, request) {
  if (!gateActive(env)) return true;
  try {
    const token = parseCookies(request)[GATE_COOKIE];
    if (!token || token.length < 20) return false;
    const hash = await sha256Hex(token);
    const row = await env.DB.prepare(
      "SELECT expires_at FROM device_tokens WHERE token_hash = ?"
    )
      .bind(hash)
      .first();
    if (!row) return false;
    return row.expires_at > new Date().toISOString();
  } catch (err) {
    // A lookup failure fails closed: the gate page, not the shelves.
    return false;
  }
}

async function handleUnlock(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") {
    return jsonResponse({ ok: false, error: "That did not come through properly." }, 400);
  }
  if (!gateActive(env)) {
    return jsonResponse({ ok: false, error: "The passcode is not set up yet." }, 503);
  }
  const hash = await ipHash(request);
  // Brute-force guard: five wrong guesses per hour per sender, then
  // the door stays shut until the hour passes.
  const attempts = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM unlock_attempts WHERE ip_hash = ? AND created_at >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 hour')"
  )
    .bind(hash)
    .first();
  if (attempts && attempts.n >= 5) {
    return jsonResponse({ ok: false, error: "Too many wrong codes. Try again later." }, 429);
  }
  const code = String(body.code || "");
  const match =
    code &&
    timingSafeEqual(await sha256Hex(code), await sha256Hex(env.SITE_PASSCODE));
  if (!match) {
    await env.DB.prepare(
      "INSERT INTO unlock_attempts (ip_hash, created_at) VALUES (?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))"
    )
      .bind(hash)
      .run();
    return jsonResponse({ ok: false, error: "That code did not match." }, 403);
  }
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let token = "";
  bytes.forEach(function (b) {
    token += b.toString(16).padStart(2, "0");
  });
  const tokenHash = await sha256Hex(token);
  const expires = new Date(Date.now() + GATE_MAX_AGE * 1000).toISOString();
  await env.DB.prepare(
    "INSERT INTO device_tokens (token_hash, created_at, expires_at) VALUES (?, strftime('%Y-%m-%dT%H:%M:%SZ','now'), ?)"
  )
    .bind(tokenHash, expires)
    .run();
  // Prune expired tokens and old attempts while here.
  await env.DB.prepare(
    "DELETE FROM device_tokens WHERE expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ','now')"
  ).run();
  await env.DB.prepare(
    "DELETE FROM unlock_attempts WHERE created_at < strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 day')"
  ).run();
  const resp = jsonResponse({ ok: true });
  resp.headers.append(
    "Set-Cookie",
    GATE_COOKIE + "=" + token + "; Max-Age=" + GATE_MAX_AGE + "; Path=/; HttpOnly; Secure; SameSite=Lax"
  );
  return resp;
}

// The gate page: a bare code box, styled like the app. It carries no
// shelf data and no app script, so a stranger sees nothing but the box.
function gateHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Bookshelf</title>
<meta name="theme-color" content="#2b1d12">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<style>
  body { margin: 0; background: #17100a; color: #f2e8d5; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { max-width: 420px; margin: 18vh auto 0; padding: 0 20px; text-align: center; }
  h1 { font-size: 28px; margin: 0 0 8px; color: #f7ecd7; }
  p { color: #c9b69a; font-size: 15px; line-height: 1.5; }
  form { display: flex; gap: 8px; margin-top: 18px; }
  input { flex: 1; min-width: 0; padding: 11px 12px; font-size: 16px; border-radius: 8px; border: 1px solid #4a3220; background: #241a10; color: #f2e8d5; }
  button { padding: 11px 16px; font-size: 15px; font-weight: 600; border-radius: 8px; border: 1px solid #d9a441; background: #d9a441; color: #241708; cursor: pointer; }
  #gateError { color: #f87171; }
</style>
</head>
<body>
<main>
<h1>Bookshelf</h1>
<p>Enter the passcode to open the bookshelf. You only need it once on this device.</p>
<form id="gateForm">
<input type="password" id="gateCode" autocomplete="current-password" placeholder="Passcode" aria-label="Passcode">
<button type="submit">Open the shelves</button>
</form>
<p id="gateError" hidden></p>
</main>
<script>
document.getElementById("gateForm").addEventListener("submit", function (e) {
  e.preventDefault();
  var code = document.getElementById("gateCode").value;
  var err = document.getElementById("gateError");
  err.hidden = true;
  fetch("/api/unlock", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: code }) })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      if (d && d.ok) { window.location.reload(); }
      else { err.textContent = (d && d.error) || "That did not work. Try again."; err.hidden = false; }
    })
    .catch(function () { err.textContent = "Could not reach the site. Try again."; err.hidden = false; });
});
</script>
</body>
</html>`;
}

// ---- API helpers ----

// The books table stores genres and formats as JSON array text
// (empty string when none). The client wants real arrays.
function parseJsonArray(value) {
  if (value === null || value === undefined) return [];
  if (Array.isArray(value)) return value.map(function (v) { return String(v); }).filter(Boolean);
  const text = String(value).trim();
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed.map(function (v) { return String(v); }).filter(Boolean);
    if (typeof parsed === "string" && parsed) return [parsed];
    return [];
  } catch (err) {
    // Not JSON after all: treat a comma separated string as a list.
    return text.split(",").map(function (v) { return v.trim(); }).filter(Boolean);
  }
}

// The library folder a Dropbox path sits in (Randy, Lisa, or All),
// or "" when the file is outside the three library folders.
function dropboxFolder(path) {
  if (!path) return "";
  const parts = String(path).split("/").filter(function (p) { return p.length > 0; });
  if (parts.length < 2 || parts[0] !== "books") return "";
  if (parts[1] !== "Randy" && parts[1] !== "Lisa" && parts[1] !== "All") return "";
  return parts[1];
}

function validId(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : 0;
}

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

function badBody() {
  return jsonResponse({ ok: false, error: "That did not come through properly." }, 400);
}

// Title and author keys use the same normalization as the seed import:
// lowercase, a leading "the " dropped from titles, every run of
// non-alphanumeric characters replaced with one space, spaces collapsed.
function titleKeyOf(title) {
  return String(title).toLowerCase().replace(/^the\s+/, "").replace(/[^a-z0-9]+/g, " ").replace(/\s+/g, " ").trim();
}

function authorKeyOf(author) {
  return String(author).toLowerCase().replace(/[^a-z0-9]+/g, " ").replace(/\s+/g, " ").trim();
}

// Dropbox file names may not contain \ / : ? * " < > | or control
// characters. The standardized name is "Title - Author" plus the
// row's current file extension, capped at 200 characters before the
// extension so the name always fits.
function sanitizeDropboxName(name) {
  return String(name).replace(/[\\/:?*"<>|\x00-\x1f\x7f]/g, "").replace(/\s+/g, " ").trim().slice(0, 200);
}

function standardizedFilename(title, author, filename) {
  const dot = String(filename || "").lastIndexOf(".");
  const ext = dot > 0 ? String(filename).slice(dot) : "";
  let base = sanitizeDropboxName(author ? title + " - " + author : title);
  if (!base) base = "Untitled";
  return base + ext;
}

// Genre table, both columns, for server-side validation of
// hand-edited genres: normalized spelling to the table's spelling.
// The same table lives in enrich_books.py; keep the two in step.
var GENRE_CANONICAL = {
  "action and adventure": "Action & Adventure",
  "adventure": "Adventure",
  "ancient history": "Ancient History",
  "architecture and design": "Architecture & Design",
  "art and photography": "Art & Photography",
  "arts and culture": "Arts & Culture",
  "astronomy": "Astronomy",
  "autobiography": "Autobiography",
  "biography": "Biography",
  "biography and memoir": "Biography & Memoir",
  "business": "Business",
  "business and economics": "Business & Economics",
  "canadian history": "Canadian History",
  "childrens books": "Children's Books",
  "christianity": "Christianity",
  "classics": "Classics",
  "comics": "Comics",
  "communication": "Communication",
  "contemporary fiction": "Contemporary Fiction",
  "contemporary romance": "Contemporary Romance",
  "cookbooks": "Cookbooks",
  "cosmic horror": "Cosmic Horror",
  "cozy mystery": "Cozy Mystery",
  "current affairs": "Current Affairs",
  "cyberpunk": "Cyberpunk",
  "dark fantasy": "Dark Fantasy",
  "detective fiction": "Detective Fiction",
  "domestic thriller": "Domestic Thriller",
  "drama and plays": "Drama & Plays",
  "dystopian": "Dystopian",
  "early readers": "Early Readers",
  "economics": "Economics",
  "education": "Education",
  "education and reference": "Education & Reference",
  "environment and climate": "Environment & Climate",
  "epic fantasy": "Epic Fantasy",
  "espionage": "Espionage",
  "ethics": "Ethics",
  "fairy tales and folklore": "Fairy Tales & Folklore",
  "family and relationships": "Family & Relationships",
  "fantasy": "Fantasy",
  "fiction": "Fiction",
  "film and television": "Film & Television",
  "finance and investing": "Finance & Investing",
  "fitness": "Fitness",
  "food and cooking": "Food & Cooking",
  "food writing": "Food Writing",
  "gothic horror": "Gothic Horror",
  "graphic literature": "Graphic Literature",
  "graphic novels": "Graphic Novels",
  "hard science fiction": "Hard Science Fiction",
  "hard-boiled": "Hard-Boiled",
  "health": "Health",
  "health and wellness": "Health & Wellness",
  "high fantasy": "High Fantasy",
  "historical fiction": "Historical Fiction",
  "historical romance": "Historical Romance",
  "history": "History",
  "horror": "Horror",
  "humour": "Humour",
  "language and linguistics": "Language & Linguistics",
  "leadership and management": "Leadership & Management",
  "legal thriller": "Legal Thriller",
  "literary fiction": "Literary Fiction",
  "magical realism": "Magical Realism",
  "manga": "Manga",
  "medical thriller": "Medical Thriller",
  "medieval history": "Medieval History",
  "memoir": "Memoir",
  "mental wellness": "Mental Wellness",
  "middle grade": "Middle Grade",
  "military fiction": "Military Fiction",
  "military history": "Military History",
  "modern history": "Modern History",
  "music": "Music",
  "mystery and crime": "Mystery & Crime",
  "nature and wildlife": "Nature & Wildlife",
  "non-fiction": "Non-Fiction",
  "outdoor recreation": "Outdoor Recreation",
  "paranormal romance": "Paranormal Romance",
  "parenting": "Parenting",
  "personal growth": "Personal Growth",
  "philosophy": "Philosophy",
  "picture books": "Picture Books",
  "poetry": "Poetry",
  "poetry and drama": "Poetry & Drama",
  "police procedural": "Police Procedural",
  "political thriller": "Political Thriller",
  "politics and government": "Politics & Government",
  "politics and society": "Politics & Society",
  "post-apocalyptic": "Post-Apocalyptic",
  "productivity": "Productivity",
  "psychological horror": "Psychological Horror",
  "psychological thriller": "Psychological Thriller",
  "psychology": "Psychology",
  "psychology and philosophy": "Psychology & Philosophy",
  "reference": "Reference",
  "relationships": "Relationships",
  "religion": "Religion",
  "religion and spirituality": "Religion & Spirituality",
  "romance": "Romance",
  "romantic comedy": "Romantic Comedy",
  "romantic suspense": "Romantic Suspense",
  "satire": "Satire",
  "science": "Science",
  "science and nature": "Science & Nature",
  "science fiction": "Science Fiction",
  "self-help": "Self-Help",
  "self-help and personal development": "Self-Help & Personal Development",
  "short stories": "Short Stories",
  "social issues": "Social Issues",
  "sociology": "Sociology",
  "space opera": "Space Opera",
  "spirituality": "Spirituality",
  "sports": "Sports",
  "sports and recreation": "Sports & Recreation",
  "supernatural horror": "Supernatural Horror",
  "survival": "Survival",
  "suspense": "Suspense",
  "sword and sorcery": "Sword & Sorcery",
  "technology": "Technology",
  "thriller and suspense": "Thriller & Suspense",
  "time travel": "Time Travel",
  "travel": "Travel",
  "travel and geography": "Travel & Geography",
  "travel memoir": "Travel Memoir",
  "true crime": "True Crime",
  "urban fantasy": "Urban Fantasy",
  "western": "Western",
  "western fiction": "Western Fiction",
  "ya contemporary": "YA Contemporary",
  "ya fantasy": "YA Fantasy",
  "ya romance": "YA Romance",
  "ya science fiction": "YA Science Fiction",
  "young adult": "Young Adult",
};

function normGenreValue(s) {
  return String(s || "").toLowerCase().replace(/&/g, "and").replace(/'/g, "").replace(/\s+/g, " ").trim();
}

// ---- API handlers ----

async function handleList(env) {
  const bookRes = await env.DB.prepare(
    "SELECT * FROM books ORDER BY title_key ASC, author_key ASC, id ASC"
  ).all();
  const books = (bookRes.results || []).map(function (row) {
    row.genres = parseJsonArray(row.genres);
    row.formats = parseJsonArray(row.formats);
    row.enriched = row.enriched || "";
    return row;
  });
  const listRes = await env.DB.prepare(
    "SELECT id, name FROM lists ORDER BY id ASC"
  ).all();
  const itemRes = await env.DB.prepare(
    "SELECT list_id, book_id FROM list_items ORDER BY list_id ASC, position ASC, book_id ASC"
  ).all();
  const itemsByList = {};
  (itemRes.results || []).forEach(function (r) {
    if (!itemsByList[r.list_id]) itemsByList[r.list_id] = [];
    itemsByList[r.list_id].push(r.book_id);
  });
  const lists = (listRes.results || []).map(function (r) {
    return { id: r.id, name: r.name, items: itemsByList[r.id] || [] };
  });
  return jsonResponse({ books: books, lists: lists });
}

async function handleSetRead(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  if (body.read !== true && body.read !== false && body.read !== 1 && body.read !== 0) {
    return jsonResponse({ ok: false, error: "Read must be true or false." }, 400);
  }
  const read = body.read === true || body.read === 1 ? 1 : 0;
  const row = await env.DB.prepare("SELECT id FROM books WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  const readOn = read === 1 ? todayUtc() : "";
  await env.DB.prepare(
    "UPDATE books SET is_read = ?, read_on = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
  ).bind(read, readOn, id).run();
  return jsonResponse({ ok: true, is_read: read, read_on: readOn });
}

async function handleSetRating(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const rating = body.rating;
  if (rating !== null) {
    const okRating =
      typeof rating === "number" &&
      Number.isFinite(rating) &&
      rating >= 0.5 &&
      rating <= 5 &&
      Math.abs(rating * 2 - Math.round(rating * 2)) < 0.000001;
    if (!okRating) {
      return jsonResponse({ ok: false, error: "Rating must be empty or a number from 0.5 to 5 in half steps." }, 400);
    }
  }
  const row = await env.DB.prepare("SELECT id FROM books WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  await env.DB.prepare(
    "UPDATE books SET rating = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
  ).bind(rating, id).run();
  return jsonResponse({ ok: true, rating: rating });
}

async function handleSetReader(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const reader = body.reader;
  if (reader !== "Randy" && reader !== "Lisa" && reader !== "All") {
    return jsonResponse({ ok: false, error: "Reader must be Randy, Lisa, or All." }, 400);
  }
  const row = await env.DB.prepare(
    "SELECT id, reader, dropbox_id, dropbox_path, filename FROM books WHERE id = ?"
  ).bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  if (reader === row.reader) return jsonResponse({ ok: true, reader: reader, queued: false });
  await env.DB.prepare(
    "UPDATE books SET reader = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
  ).bind(reader, id).run();
  // The file follows the Reader at the next nightly check. The
  // Worker cannot reach Dropbox itself, so the move is queued here
  // and the nightly sync applies it, like pending_renames. The
  // latest Reader wins: an earlier queued move for this book is
  // replaced, so two quick changes move the file once. No queue row
  // when there is no file to move, or when the file sits outside
  // the three library folders.
  let queued = false;
  if (row.dropbox_path && dropboxFolder(row.dropbox_path)) {
    await env.DB.prepare("DELETE FROM pending_moves WHERE book_id = ?").bind(id).run();
    await env.DB.prepare(
      "INSERT INTO pending_moves (book_id, target_folder, dropbox_id, dropbox_path, filename, queued_at) VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))"
    ).bind(id, reader, row.dropbox_id || "", row.dropbox_path, row.filename || "").run();
    queued = true;
  }
  return jsonResponse({ ok: true, reader: reader, queued: queued });
}

async function handleSetTitleAuthor(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const title = typeof body.title === "string" ? body.title.trim() : "";
  const author = typeof body.author === "string" ? body.author.trim() : "";
  if (!title) return jsonResponse({ ok: false, error: "Give the book a title." }, 400);
  const row = await env.DB.prepare(
    "SELECT id, title, author, filename, dropbox_path FROM books WHERE id = ?"
  ).bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  if (title === row.title && author === (row.author || "")) {
    return jsonResponse({ ok: true });
  }
  const titleKey = titleKeyOf(title);
  const authorKey = authorKeyOf(author);
  const dupe = await env.DB.prepare(
    "SELECT id FROM books WHERE title_key = ? AND author_key = ? AND id != ?"
  ).bind(titleKey, authorKey, id).first();
  if (dupe) return jsonResponse({ ok: false, error: "Another book already has that title and author." }, 400);
  await env.DB.prepare(
    "UPDATE books SET title = ?, author = ?, title_key = ?, author_key = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
  ).bind(title, author, titleKey, authorKey, id).run();
  // The Worker has no Dropbox access, so the rename itself is left
  // for the nightly job: record it in pending_renames and the job
  // renames old_path to new_filename.
  let newFilename = null;
  if (row.dropbox_path) {
    newFilename = standardizedFilename(title, author, row.filename || "");
    await env.DB.prepare(
      "INSERT INTO pending_renames (book_id, old_path, new_filename, created_at) VALUES (?, ?, ?, datetime('now'))"
    ).bind(id, row.dropbox_path, newFilename).run();
  }
  return jsonResponse({ ok: true, new_filename: newFilename });
}

const MAX_COVER_BYTES = 5 * 1024 * 1024;

// Cover type from the file's own bytes, not its claimed name: JPEG
// starts FF D8 FF, PNG starts 89 50 4E 47, WebP is RIFF then WEBP.
function coverTypeFromBytes(bytes) {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "jpg";
  if (bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return "png";
  if (bytes.length >= 12 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) return "webp";
  return "";
}

async function sha256HexBytes(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
}

// The R2 key for a cover: the book id plus the first 12 hex digits
// of the file's SHA-256, so a replaced cover always gets a new key
// and a stale cached copy can never show. The stored cover_url is
// the matching /covers/ path.
function coverKey(id, hash, ext) {
  return id + "-" + hash.slice(0, 12) + "." + ext;
}

function localCoverKey(coverUrl) {
  if (typeof coverUrl !== "string") return "";
  const m = coverUrl.match(/^\/covers\/(.+)$/);
  return m ? m[1] : "";
}

async function handleSetCover(env, request) {
  let form;
  try {
    form = await request.formData();
  } catch (err) {
    return badBody();
  }
  const id = validId(form.get("id"));
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const file = form.get("cover");
  if (!file || typeof file !== "object" || typeof file.arrayBuffer !== "function") {
    return jsonResponse({ ok: false, error: "Choose a cover photo first." }, 400);
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length === 0) return jsonResponse({ ok: false, error: "That cover photo is empty." }, 400);
  if (bytes.length > MAX_COVER_BYTES) return jsonResponse({ ok: false, error: "Cover photos must be at most 5 MB." }, 400);
  const ext = coverTypeFromBytes(bytes);
  if (!ext) return jsonResponse({ ok: false, error: "Cover photos must be a JPEG, PNG, or WebP image." }, 400);
  const row = await env.DB.prepare("SELECT id, cover_url FROM books WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  if (!env.COVERS) return jsonResponse({ ok: false, error: "Cover storage is not set up yet." }, 500);
  const hash = await sha256HexBytes(bytes);
  const key = coverKey(id, hash, ext);
  const contentType = ext === "jpg" ? "image/jpeg" : ext === "png" ? "image/png" : "image/webp";
  await env.COVERS.put(key, bytes, { httpMetadata: { contentType: contentType } });
  const oldKey = localCoverKey(row.cover_url);
  if (oldKey && oldKey !== key) {
    try {
      await env.COVERS.delete(oldKey);
    } catch (err) {
      // A leftover copy is harmless; the row already points at the new key.
    }
  }
  // Uploading a cover is a change to a pulled field other than the
  // title or author, so it locks the book against automatic updates.
  const coverUrl = "/covers/" + key;
  await env.DB.prepare(
    "UPDATE books SET cover_url = ?, locked = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
  ).bind(coverUrl, 1, id).run();
  return jsonResponse({ ok: true, cover_url: coverUrl });
}

// ---- Book refresh: Hardcover, then Google Books, then Open Library ----

// The refresh lookup reuses the backfills' discipline
// (backfill_hardcover.py, backfill_googlebooks_descriptions.py):
// a candidate only counts when its title agrees with the stored
// title AND at least one of its authors agrees with the stored
// author. A wrong book's data is worse than none, so a candidate
// that fails either check is never used. Titles and authors are
// never invented: the refresh never writes them. Genres go through
// the GENRE_CANONICAL whitelist, and the year guard applies to
// published_date: an edition year that disagrees with a stored
// year does not overwrite it. Hardcover ratings never go into
// google_rating or ratings_count, and a 0-vote Hardcover figure
// is never written. The Worker never writes a remote cover URL
// into cover_url: a cover is only stored after it has been saved
// to R2 first, through the same scheme as handleSetCover.

function stripAccents(s) {
  return String(s || "").normalize("NFKD").replace(/[\u0300-\u036f]/g, "");
}

function normText(s) {
  return stripAccents(s).toLowerCase().replace(/[^a-z0-9]+/g, " ").replace(/\s+/g, " ").trim();
}

function titleKeyNorm(t) {
  const k = normText(t);
  return k.indexOf("the ") === 0 ? k.slice(4) : k;
}

function stripSubtitle(t) {
  const s = String(t || "").trim();
  const i = s.indexOf(": ");
  return i >= 0 ? s.slice(0, i).trim() : s;
}

function titleAgrees(stored, cand) {
  const s = titleKeyNorm(stored), c = titleKeyNorm(cand);
  if (!s || !c) return false;
  if (s === c) return true;
  if (titleKeyNorm(stripSubtitle(cand)) === s) return true;
  if (titleKeyNorm(stripSubtitle(stored)) === c) return true;
  return false;
}

function authorWords(a) {
  return normText(a).split(" ").filter(function (w) { return w.length > 1; });
}

function authorCompatible(a, b) {
  if (normText(a) === normText(b)) return true;
  const wa = authorWords(a), wb = authorWords(b);
  if (!wa.length || !wb.length) return false;
  const inList = function (words, w) { return words.indexOf(w) !== -1; };
  const waInWb = wa.every(function (w) { return inList(wb, w); });
  const wbInWa = wb.every(function (w) { return inList(wa, w); });
  return waInWb || wbInWa;
}

function yearOfDate(s) {
  const m = String(s || "").match(/^(\d{4})/);
  return m ? Number(m[1]) : null;
}

function cleanIsbn(raw) {
  const s = String(raw || "").replace(/[^0-9Xx]/g, "");
  return s.length === 10 || s.length === 13 ? s : "";
}

// Languages are stored as three-letter codes (eng, fre, spa) from the
// lookups. The map gives the display name; anything not in it is shown
// as typed. A name or a code matches case-insensitively when saving.
const LANGUAGE_NAMES = {
  eng: "English", fre: "French", spa: "Spanish", ger: "German",
  tur: "Turkish", por: "Portuguese", pol: "Polish", ita: "Italian",
  chi: "Chinese", cat: "Catalan", rus: "Russian", heb: "Hebrew",
  dut: "Dutch", rum: "Romanian", jpn: "Japanese", syc: "Syriac"
};
const LANGUAGE_CODES = {};
Object.keys(LANGUAGE_NAMES).forEach(function (code) {
  LANGUAGE_CODES[code] = code;
  LANGUAGE_CODES[LANGUAGE_NAMES[code].toLowerCase()] = code;
});
function languageCodeOf(input) {
  const raw = String(input || "").trim();
  if (!raw) return "";
  const known = LANGUAGE_CODES[raw.toLowerCase()];
  if (known) return known;
  return raw.slice(0, 40);
}

function canonicalGenres(list) {
  const out = [];
  (list || []).forEach(function (g) {
    const raw = String(g || "").trim();
    if (!raw) return;
    const canonical = GENRE_CANONICAL[normGenreValue(raw)];
    if (canonical && out.indexOf(canonical) === -1) out.push(canonical);
  });
  return out.slice(0, 5);
}

function candidateTitlesOf(title, subtitle) {
  const titles = [];
  const t = String(title || "").trim();
  if (t) titles.push(t);
  const sub = String(subtitle || "").trim();
  if (t && sub) titles.push(t + ": " + sub);
  return titles;
}

// Strict match for a candidate: some candidate title must agree
// with the stored title AND at least one author must agree with
// the stored author. A blank stored author matches only on exact
// title equality (exactTitleOnly), the same bar as the Hardcover
// backfill.
function candidateMatches(row, titles, authors, exactTitleOnly) {
  const stored = row.title || "";
  let titleOk = false;
  if (exactTitleOnly) {
    titleOk = titles.some(function (t) { return titleKeyNorm(t) === titleKeyNorm(stored); });
  } else {
    titleOk = titles.some(function (t) { return titleAgrees(stored, t); });
  }
  if (!titleOk) return false;
  const storedAuthor = row.author || "";
  if (!storedAuthor.trim()) return exactTitleOnly;
  return (authors || []).some(function (name) { return authorCompatible(storedAuthor, name); });
}

const HC_SEARCH_QUERY = "query($q: String!) { search(query: $q, query_type: \"Book\", per_page: 5) { results } }";
const HC_EDITIONS_QUERY = "query($isbn13: String!) { editions(where: {isbn_13: {_eq: $isbn13}}, limit: 3) { id title isbn_13 isbn_10 pages release_date release_year publisher { name } image { url } book { id title subtitle description release_year release_date pages rating ratings_count contributions { contribution author { name } } taggings { tag { tag } } image { url } book_series { series { name } position } } } }";

async function hcGraphQL(env, query, variables) {
  if (!env.HARDCOVER_API_KEY) return null;
  try {
    const resp = await fetch("https://api.hardcover.app/v1/graphql", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": "Bearer " + env.HARDCOVER_API_KEY },
      body: JSON.stringify({ query: query, variables: variables }),
    });
    if (resp.status === 429) return { rateLimited: true };
    if (!resp.ok) return null;
    const data = await resp.json().catch(function () { return null; });
    if (!data || data.errors) return null;
    return { data: data.data || {} };
  } catch (err) {
    return null;
  }
}

function hcBookAuthors(book) {
  const names = [];
  ((book || {}).contributions || []).forEach(function (c) {
    if ((c.contribution || "") !== "Author") return;
    const name = (((c.author || {}).name) || "").trim();
    if (name && names.indexOf(name) === -1) names.push(name);
  });
  return names;
}

function hcCandidateFromEdition(ed) {
  const book = ed.book || {};
  const series = (book.book_series || []).map(function (bs) {
    return { name: ((bs.series || {}).name || ""), position: bs.position === undefined ? null : bs.position };
  }).filter(function (s) { return s.name; });
  return {
    title: book.title || ed.title || "",
    subtitle: book.subtitle || "",
    authors: hcBookAuthors(book),
    description: book.description || "",
    release_year: book.release_year || null,
    release_date: book.release_date || "",
    pages: book.pages || null,
    genres: ((book.taggings || []).map(function (t) { return ((t.tag || {}).tag || ""); })),
    isbn: cleanIsbn(ed.isbn_13 || "") || cleanIsbn(ed.isbn_10 || ""),
    edition_pages: ed.pages || null,
    edition_release_date: ed.release_date || "",
    edition_release_year: ed.release_year || null,
    publisher: ((ed.publisher || {}).name || ""),
    cover_url: ((book.image || {}).url || "") || ((ed.image || {}).url || ""),
    series_name: series.length ? series[0].name : "",
    series_position: series.length ? series[0].position : null,
    hardcover_rating: book.rating === undefined ? null : book.rating,
    hardcover_ratings_count: book.ratings_count || 0,
    google_rating: null,
    ratings_count: null,
  };
}

function hcCandidateFromDoc(doc) {
  const series = doc.series_names || [];
  return {
    title: doc.title || "",
    subtitle: doc.subtitle || "",
    authors: (doc.author_names || []).slice(),
    description: doc.description || "",
    release_year: doc.release_year || null,
    release_date: doc.release_date || "",
    pages: doc.pages || null,
    genres: (doc.genres || []).concat(doc.tags || []),
    isbn: (doc.isbns || []).map(function (v) { return cleanIsbn(v); }).filter(function (v) { return v.length === 13; })[0] ||
      (doc.isbns || []).map(function (v) { return cleanIsbn(v); }).filter(function (v) { return v.length === 10; })[0] || "",
    edition_pages: null,
    edition_release_date: "",
    edition_release_year: null,
    publisher: "",
    cover_url: ((doc.image || {}).url || ""),
    series_name: series.length ? series[0] : "",
    series_position: null,
    hardcover_rating: doc.rating === undefined ? null : doc.rating,
    hardcover_ratings_count: doc.ratings_count || 0,
    google_rating: null,
    ratings_count: null,
  };
}

async function hcSearchDescription(env, row) {
  const q = String(row.title || "").trim() + ((row.author || "").trim() ? " " + String(row.author).trim() : "");
  const s = await hcGraphQL(env, HC_SEARCH_QUERY, { q: q });
  if (!s || s.rateLimited) return "";
  const hits = (((s.data.search || {}).results || {}).hits || []);
  const blankAuthor = !(row.author || "").trim();
  for (let i = 0; i < hits.length; i++) {
    const doc = (hits[i] && hits[i].document) || {};
    const titles = candidateTitlesOf(doc.title || "", doc.subtitle || "");
    if (!candidateMatches(row, titles, doc.author_names || [], blankAuthor)) continue;
    const desc = (doc.description || "").trim();
    if (desc) return desc;
  }
  return "";
}

async function hcLookup(env, row) {
  if (!env.HARDCOVER_API_KEY) return { candidate: null, attempted: false, completed: false };
  const isbn = cleanIsbn(row.isbn || "");
  if (isbn.length === 13) {
    const ed = await hcGraphQL(env, HC_EDITIONS_QUERY, { isbn13: isbn });
    if (ed && ed.rateLimited) return { candidate: null, attempted: true, completed: false };
    if (ed) {
      const editions = ed.data.editions || [];
      for (let i = 0; i < editions.length; i++) {
        let cand = hcCandidateFromEdition(editions[i]);
        const titles = candidateTitlesOf(cand.title, cand.subtitle);
        if (!titles.some(function (t) { return titleAgrees(row.title || "", t); })) continue;
        const storedAuthor = row.author || "";
        if (storedAuthor.trim() && !cand.authors.some(function (a) { return authorCompatible(storedAuthor, a); })) continue;
        if (!(cand.description || "").trim() && !(row.description || "").trim()) {
          const desc = await hcSearchDescription(env, row);
          if (desc) cand.description = desc;
        }
        return { candidate: cand, attempted: true, completed: true };
      }
    }
  }
  const q = String(row.title || "").trim() + ((row.author || "").trim() ? " " + String(row.author).trim() : "");
  const s = await hcGraphQL(env, HC_SEARCH_QUERY, { q: q });
  if (s && s.rateLimited) return { candidate: null, attempted: true, completed: false };
  if (!s) return { candidate: null, attempted: true, completed: false };
  const hits = (((s.data.search || {}).results || {}).hits || []);
  const docs = hits.map(function (h) { return (h && h.document) || {}; });
  const blankAuthor = !(row.author || "").trim();
  for (let i = 0; i < docs.length; i++) {
    const doc = docs[i];
    const titles = candidateTitlesOf(doc.title || "", doc.subtitle || "");
    if (!candidateMatches(row, titles, doc.author_names || [], blankAuthor)) continue;
    return { candidate: hcCandidateFromDoc(doc), attempted: true, completed: true };
  }
  return { candidate: null, attempted: true, completed: true };
}

async function gbLookup(env, row) {
  if (!env.GOOGLE_BOOKS_API_KEY) return { candidate: null, attempted: false, completed: false };
  const q = "intitle:" + encodeURIComponent(row.title || "") +
    ((row.author || "").trim() ? "+inauthor:" + encodeURIComponent(row.author) : "");
  const url = "https://www.googleapis.com/books/v1/volumes?q=" + q + "&maxResults=5&key=" + encodeURIComponent(env.GOOGLE_BOOKS_API_KEY);
  let data = null;
  try {
    const resp = await fetch(url, { headers: { "User-Agent": "Bookshelf/1.0 (personal library app)" } });
    if (resp.status === 429) return { candidate: null, attempted: true, completed: false };
    if (!resp.ok) return { candidate: null, attempted: true, completed: false };
    data = await resp.json().catch(function () { return null; });
  } catch (err) {
    return { candidate: null, attempted: true, completed: false };
  }
  if (!data) return { candidate: null, attempted: true, completed: false };
  const items = (data.items || []).map(function (it) { return it.volumeInfo || {}; });
  for (let i = 0; i < items.length; i++) {
    const info = items[i];
    if (!candidateMatches(row, [info.title || ""], info.authors || [], false)) continue;
    const identifiers = info.industryIdentifiers || [];
    let isbn = "";
    identifiers.forEach(function (x) {
      if (x.type === "ISBN_13" && cleanIsbn(x.identifier)) isbn = cleanIsbn(x.identifier);
    });
    if (!isbn) {
      identifiers.forEach(function (x) {
        if (x.type === "ISBN_10" && cleanIsbn(x.identifier)) isbn = cleanIsbn(x.identifier);
      });
    }
    const links = info.imageLinks || {};
    return {
      candidate: {
        title: info.title || "",
        subtitle: info.subtitle || "",
        authors: (info.authors || []).slice(),
        description: info.description || "",
        release_year: yearOfDate(info.publishedDate || ""),
        release_date: info.publishedDate || "",
        pages: info.pageCount || null,
        genres: (info.categories || []).slice(),
        isbn: isbn,
        edition_pages: null,
        edition_release_date: "",
        edition_release_year: null,
        publisher: info.publisher || "",
        cover_url: links.thumbnail || links.smallThumbnail || "",
        series_name: "",
        series_position: null,
        hardcover_rating: null,
        hardcover_ratings_count: null,
        google_rating: info.averageRating === undefined ? null : info.averageRating,
        ratings_count: info.ratingsCount === undefined ? null : info.ratingsCount,
      },
      attempted: true,
      completed: true,
    };
  }
  return { candidate: null, attempted: true, completed: true };
}

async function olLookup(env, row) {
  const url = "https://openlibrary.org/search.json?title=" + encodeURIComponent(row.title || "") +
    "&author=" + encodeURIComponent(row.author || "") + "&limit=5";
  let data = null;
  try {
    const resp = await fetch(url, { headers: { "User-Agent": "Bookshelf/1.0 (personal library app)" } });
    if (resp.status === 429) return { candidate: null, attempted: true, completed: false };
    if (!resp.ok) return { candidate: null, attempted: true, completed: false };
    data = await resp.json().catch(function () { return null; });
  } catch (err) {
    return { candidate: null, attempted: true, completed: false };
  }
  if (!data) return { candidate: null, attempted: true, completed: false };
  const docs = data.docs || [];
  for (let i = 0; i < docs.length; i++) {
    const doc = docs[i];
    if (!candidateMatches(row, [doc.title || ""], doc.author_name || [], false)) continue;
    const isbns = doc.isbn || [];
    let isbn = "";
    isbns.forEach(function (v) { if (!isbn && cleanIsbn(v).length === 13) isbn = cleanIsbn(v); });
    if (!isbn) {
      isbns.forEach(function (v) { if (!isbn && cleanIsbn(v).length === 10) isbn = cleanIsbn(v); });
    }
    const firstYear = doc.first_publish_year || null;
    return {
      candidate: {
        title: doc.title || "",
        subtitle: doc.subtitle || "",
        authors: (doc.author_name || []).slice(),
        description: typeof doc.description === "string" ? doc.description : "",
        release_year: firstYear,
        release_date: firstYear ? String(firstYear) : "",
        pages: doc.number_of_pages_median || null,
        genres: (doc.subject || []).slice(),
        isbn: isbn,
        edition_pages: null,
        edition_release_date: "",
        edition_release_year: null,
        publisher: (doc.publisher || [])[0] || "",
        cover_url: doc.cover_i ? "https://covers.openlibrary.org/b/id/" + doc.cover_i + "-L.jpg" : "",
        series_name: "",
        series_position: null,
        hardcover_rating: null,
        hardcover_ratings_count: null,
        google_rating: null,
        ratings_count: null,
      },
      attempted: true,
      completed: true,
    };
  }
  return { candidate: null, attempted: true, completed: true };
}

// Lookup order is Hardcover, then Google Books, then Open Library.
// The first source that matches supplies the pulled fields; the
// cover comes from the first matching source that has one. A source
// whose secret is missing, that answers 429, or that errors is
// skipped, never fatal. Returns the matched candidate, its source,
// the best cover URL, and whether any source completed a lookup.
async function lookupBook(env, row) {
  const sources = [
    { name: "hardcover", run: hcLookup },
    { name: "google", run: gbLookup },
    { name: "openlibrary", run: olLookup },
  ];
  let candidate = null;
  let source = null;
  let coverUrl = "";
  let completed = false;
  for (let i = 0; i < sources.length; i++) {
    let result;
    try {
      result = await sources[i].run(env, row);
    } catch (err) {
      result = { candidate: null, attempted: true, completed: false };
    }
    if (!result) continue;
    if (result.completed) completed = true;
    if (!result.candidate) continue;
    if (!candidate) {
      candidate = result.candidate;
      source = sources[i].name;
    }
    if (!coverUrl && result.candidate.cover_url) coverUrl = result.candidate.cover_url;
    if (candidate && coverUrl) break;
  }
  return { candidate: candidate, source: source, coverUrl: coverUrl, completed: completed };
}

// An explicit refresh OVERWRITES pulled fields with fresh values:
// description, genres, published_date, year, page_count, isbn,
// google_rating + ratings_count (Google Books only),
// hardcover_rating + hardcover_ratings_count (Hardcover only,
// votes above zero), series_name and series_position (Hardcover
// when confirmed). It never touches title, author, reader, read
// mark or date, rating, lists, or the locked flag. The year guard:
// an edition year that disagrees with a stored year overwrites
// neither published_date nor year. A field the candidate does not
// carry keeps its stored value. Returns the SET pairs to write
// and the list of field names that actually changed.
function buildRefreshSets(row, cand, source) {
  const sets = [];
  const changed = [];
  const storedYear = row.year === null || row.year === undefined || row.year === "" ? null : Number(row.year);
  const candPub = (cand.edition_release_date || cand.release_date || "").trim();
  const candPubYear = yearOfDate(candPub);
  const yearGuardBlocks = storedYear !== null && candPubYear !== null && candPubYear !== storedYear;
  if (cand.description && String(cand.description).trim() && cand.description !== (row.description || "")) {
    sets.push(["description", cand.description.trim()]);
    changed.push("description");
  }
  const genres = canonicalGenres(cand.genres || []);
  if (genres.length) {
    const storedGenres = JSON.stringify(parseJsonArray(row.genres));
    if (JSON.stringify(genres) !== storedGenres) {
      sets.push(["genres", JSON.stringify(genres)]);
      changed.push("genres");
    }
  }
  if (candPub && !yearGuardBlocks && candPub !== (row.published_date || "")) {
    sets.push(["published_date", candPub]);
    changed.push("published_date");
  }
  const candYear = cand.release_year || cand.edition_release_year || candPubYear;
  if ((storedYear === null || storedYear === 0) && candYear) {
    sets.push(["year", Number(candYear)]);
    changed.push("year");
  }
  const pages = cand.edition_pages || cand.pages;
  if (pages && Number(pages) !== row.page_count) {
    sets.push(["page_count", Number(pages)]);
    changed.push("page_count");
  }
  if (cand.isbn && cand.isbn !== (row.isbn || "")) {
    sets.push(["isbn", cand.isbn]);
    changed.push("isbn");
  }
  if (source === "google" && cand.google_rating !== null && cand.google_rating !== undefined) {
    if (Number(cand.google_rating) !== row.google_rating) {
      sets.push(["google_rating", Number(cand.google_rating)]);
      changed.push("google_rating");
    }
    if (cand.ratings_count !== null && cand.ratings_count !== undefined && Number(cand.ratings_count) !== row.ratings_count) {
      sets.push(["ratings_count", Number(cand.ratings_count)]);
      changed.push("ratings_count");
    }
  }
  if (source === "hardcover" && cand.hardcover_rating !== null && cand.hardcover_rating !== undefined &&
      cand.hardcover_ratings_count > 0) {
    if (Number(cand.hardcover_rating) !== row.hardcover_rating) {
      sets.push(["hardcover_rating", Number(cand.hardcover_rating)]);
      changed.push("hardcover_rating");
    }
    if (Number(cand.hardcover_ratings_count) !== row.hardcover_ratings_count) {
      sets.push(["hardcover_ratings_count", Number(cand.hardcover_ratings_count)]);
      changed.push("hardcover_ratings_count");
    }
  }
  if (cand.series_name && cand.series_name !== (row.series_name || "")) {
    sets.push(["series_name", cand.series_name]);
    changed.push("series_name");
  }
  if (cand.series_position !== null && cand.series_position !== undefined &&
      Number(cand.series_position) !== row.series_position) {
    sets.push(["series_position", Number(cand.series_position)]);
    changed.push("series_position");
  }
  return { sets: sets, changed: changed };
}

// Fetch a cover image from a source URL and store it in R2 with
// the same scheme as handleSetCover. Returns the new /covers/ URL,
// or "" when the image could not be fetched or is not a supported
// image. A remote URL is never written to cover_url.
async function storeCoverFromUrl(env, id, oldCoverUrl, remoteUrl) {
  if (!env.COVERS || !remoteUrl) return "";
  try {
    const resp = await fetch(remoteUrl, { headers: { "User-Agent": "Bookshelf/1.0 (personal library app)" } });
    if (!resp.ok) return "";
    const bytes = new Uint8Array(await resp.arrayBuffer());
    if (!bytes.length || bytes.length > MAX_COVER_BYTES) return "";
    const ext = coverTypeFromBytes(bytes);
    if (!ext) return "";
    const hash = await sha256HexBytes(bytes);
    const key = coverKey(id, hash, ext);
    const contentType = ext === "jpg" ? "image/jpeg" : ext === "png" ? "image/png" : "image/webp";
    await env.COVERS.put(key, bytes, { httpMetadata: { contentType: contentType } });
    const oldKey = localCoverKey(oldCoverUrl);
    if (oldKey && oldKey !== key) {
      try {
        await env.COVERS.delete(oldKey);
      } catch (err) {
        // A leftover copy is harmless; the row already points at the new key.
      }
    }
    return "/covers/" + key;
  } catch (err) {
    return "";
  }
}

async function handleRefreshBook(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const row = await env.DB.prepare("SELECT * FROM books WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  const lookup = await lookupBook(env, row);
  if (!lookup.candidate) {
    return jsonResponse({ ok: true, matched: false, changed: [], cover: false, source: null });
  }
  const built = buildRefreshSets(row, lookup.candidate, lookup.source);
  const sets = built.sets.slice();
  const params = built.sets.map(function (pair) { return pair[1]; });
  const changed = built.changed.slice();
  let coverChanged = false;
  if (lookup.coverUrl) {
    const stored = await storeCoverFromUrl(env, id, row.cover_url || "", lookup.coverUrl);
    if (stored && stored !== (row.cover_url || "")) {
      coverChanged = true;
      changed.push("cover");
      sets.push(["cover_url", stored]);
      params.push(stored);
    }
  }
  if (sets.length) {
    const sql = "UPDATE books SET " + sets.map(function (pair) { return pair[0] + " = ?"; }).join(", ") +
      ", updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?";
    await env.DB.prepare(sql).bind(...params, id).run();
  }
  return jsonResponse({ ok: true, matched: true, changed: changed, cover: coverChanged, source: lookup.source });
}

async function handleListReorder(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const listId = validId(body.list_id);
  if (!listId) return jsonResponse({ ok: false, error: "Bad list id." }, 400);
  if (!Array.isArray(body.order)) {
    return jsonResponse({ ok: false, error: "Give the new order as a list of book ids." }, 400);
  }
  const list = await env.DB.prepare("SELECT id FROM lists WHERE id = ?").bind(listId).first();
  if (!list) return jsonResponse({ ok: false, error: "List not found." }, 404);
  const res = await env.DB.prepare(
    "SELECT book_id FROM list_items WHERE list_id = ? ORDER BY position ASC, book_id ASC"
  ).bind(listId).all();
  const current = (res.results || []).map(function (r) { return r.book_id; });
  const order = body.order.map(function (v) { return validId(v); });
  const sameSet = order.length === current.length &&
    order.every(function (v) { return v !== 0 && current.indexOf(v) !== -1; }) &&
    current.every(function (v) { return order.indexOf(v) !== -1; });
  if (!sameSet) {
    return jsonResponse({ ok: false, error: "The order does not match the books in the list." }, 400);
  }
  for (let i = 0; i < order.length; i++) {
    await env.DB.prepare(
      "UPDATE list_items SET position = ? WHERE list_id = ? AND book_id = ?"
    ).bind(i, listId, order[i]).run();
  }
  return jsonResponse({ ok: true });
}

// Nightly cover fill: up to 20 books with no cover, oldest added
// first, looked up in the same Hardcover, Google Books, Open
// Library order as the immediate refresh, and stored in R2 with
// the same scheme. Only the cover is filled here, never any other
// field. A book whose lookup completed (a source answered, match
// or not) is stamped with cover_checked_at, so a book with no
// cover to be found is not retried every night. A book no source
// could be tried for (no secrets yet, or a 429) is left unstamped
// and tried again the next night.
async function runCoverFill(env) {
  if (!env.COVERS) {
    console.log("bookshelf cover fill: no COVERS binding, nothing filled");
    return { checked: 0, filled: 0, noCover: 0, skipped: 0 };
  }
  const res = await env.DB.prepare(
    "SELECT * FROM books WHERE cover_url = ? AND cover_checked_at = ? ORDER BY added_at ASC, id ASC LIMIT ?"
  ).bind("", "", 20).all();
  const books = res.results || [];
  let filled = 0;
  let noCover = 0;
  let skipped = 0;
  for (let i = 0; i < books.length; i++) {
    const row = books[i];
    let lookup;
    try {
      lookup = await lookupBook(env, row);
    } catch (err) {
      skipped++;
      continue;
    }
    if (!lookup.completed) {
      skipped++;
      continue;
    }
    let coverChanged = false;
    if (lookup.coverUrl) {
      const stored = await storeCoverFromUrl(env, row.id, row.cover_url || "", lookup.coverUrl);
      if (stored) {
        coverChanged = true;
        await env.DB.prepare(
          "UPDATE books SET cover_url = ?, cover_checked_at = strftime('%Y-%m-%dT%H:%M:%SZ','now'), updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
        ).bind(stored, row.id).run();
      }
    }
    if (coverChanged) {
      filled++;
    } else {
      noCover++;
      await env.DB.prepare(
        "UPDATE books SET cover_checked_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
      ).bind(row.id).run();
    }
  }
  console.log("bookshelf cover fill: checked=" + books.length + " filled=" + filled + " no-cover=" + noCover + " skipped=" + skipped);
  return { checked: books.length, filled: filled, noCover: noCover, skipped: skipped };
}

async function handleSetDetails(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const title = typeof body.title === "string" ? body.title.trim() : "";
  const author = typeof body.author === "string" ? body.author.trim() : "";
  if (!title) return jsonResponse({ ok: false, error: "Give the book a title." }, 400);
  const description = typeof body.description === "string" ? body.description.trim() : "";
  const publishedDate = typeof body.published_date === "string" ? body.published_date.trim().slice(0, 40) : "";
  const publisher = typeof body.publisher === "string" ? body.publisher.trim().slice(0, 200) : "";
  const seriesName = typeof body.series_name === "string" ? body.series_name.trim().slice(0, 200) : "";
  // The book number accepts decimals (1.5, 0.5 for novellas) or
  // blank for no number. Anything else is rejected.
  let seriesPosition = null;
  if (body.series_position !== null && body.series_position !== undefined && String(body.series_position).trim() !== "") {
    const sp = Number(body.series_position);
    if (!Number.isFinite(sp) || sp < 0) {
      return jsonResponse({ ok: false, error: "Book number must be a number of zero or more, or empty to clear it." }, 400);
    }
    seriesPosition = sp;
  }
  let pageCount = null;
  if (body.page_count !== null && body.page_count !== undefined && String(body.page_count).trim() !== "") {
    const n = Number(body.page_count);
    if (!Number.isInteger(n) || n <= 0) {
      return jsonResponse({ ok: false, error: "Pages must be a whole number above zero." }, 400);
    }
    pageCount = n;
  }
  // Year, ISBN and Language are only touched when the save sends
  // them: an older page that does not know these fields must not
  // wipe them. Empty clears the field, otherwise the value is
  // validated. Year must be a whole number from 1000 to 2100.
  const hasYear = body.year !== null && body.year !== undefined;
  let year = null;
  if (hasYear && String(body.year).trim() !== "") {
    const y = Number(body.year);
    if (!Number.isInteger(y) || y < 1000 || y > 2100) {
      return jsonResponse({ ok: false, error: "Year must be a whole number from 1000 to 2100, or empty to clear it." }, 400);
    }
    year = y;
  }
  // ISBN: empty clears it, otherwise 10 or 13 digits after stripping
  // dashes and spaces, with an X allowed as a check digit.
  const hasIsbn = typeof body.isbn === "string";
  let isbn = "";
  if (hasIsbn && body.isbn.trim() !== "") {
    const cleaned = cleanIsbn(body.isbn);
    if (!cleaned) {
      return jsonResponse({ ok: false, error: "ISBN must be 10 or 13 digits, or empty to clear it." }, 400);
    }
    isbn = cleaned;
  }
  // Language: a known name or code becomes its three-letter code,
  // anything else is stored as typed, trimmed, at most 40 chars.
  const hasLanguage = body.language !== null && body.language !== undefined;
  const language = hasLanguage ? languageCodeOf(body.language) : "";
  // Genres: a comma separated string or an array. Each value must
  // match the genre table (either column); the stored spelling is
  // the table's, and anything else is rejected, naming the bad value.
  let genreInput = [];
  if (typeof body.genres === "string") genreInput = body.genres.split(",");
  else if (Array.isArray(body.genres)) genreInput = body.genres;
  const genres = [];
  const badGenres = [];
  genreInput.forEach(function (g) {
    const raw = String(g || "").trim();
    if (!raw) return;
    const canonical = GENRE_CANONICAL[normGenreValue(raw)];
    if (!canonical) {
      badGenres.push(raw);
      return;
    }
    if (genres.indexOf(canonical) === -1) genres.push(canonical);
  });
  if (badGenres.length) {
    return jsonResponse({ ok: false, error: "These are not in the genre list: " + badGenres.join(", ") + "." }, 400);
  }
  if (genres.length > 5) genres.length = 5;
  const row = await env.DB.prepare(
    "SELECT id, title, author, filename, dropbox_path, description, published_date, page_count, publisher, genres, series_name, series_position, year, isbn, language, locked FROM books WHERE id = ?"
  ).bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  const newGenres = JSON.stringify(genres);
  const oldGenres = row.genres || "[]";
  const oldSeriesName = row.series_name || "";
  const oldSeriesPosition = (row.series_position === null || row.series_position === undefined || row.series_position === "") ? null : Number(row.series_position);
  const oldYear = (row.year === null || row.year === undefined || row.year === "") ? null : Number(row.year);
  const yearChanged = hasYear && year !== oldYear;
  const isbnChanged = hasIsbn && isbn !== (row.isbn || "");
  const languageChanged = hasLanguage && language !== (row.language || "");
  const titleChanged = title !== row.title;
  const authorChanged = author !== (row.author || "");
  const otherChanged =
    description !== (row.description || "") ||
    publishedDate !== (row.published_date || "") ||
    pageCount !== row.page_count ||
    publisher !== (row.publisher || "") ||
    seriesName !== oldSeriesName ||
    seriesPosition !== oldSeriesPosition ||
    yearChanged ||
    isbnChanged ||
    languageChanged ||
    newGenres !== oldGenres;
  if (!titleChanged && !authorChanged && !otherChanged) {
    return jsonResponse({ ok: true });
  }
  const titleKey = titleKeyOf(title);
  const authorKey = authorKeyOf(author);
  if (titleChanged || authorChanged) {
    const dupe = await env.DB.prepare(
      "SELECT id FROM books WHERE title_key = ? AND author_key = ? AND id != ?"
    ).bind(titleKey, authorKey, id).first();
    if (dupe) return jsonResponse({ ok: false, error: "Another book already has that title and author." }, 400);
  }
  // Only changed fields are written. A change to any field other
  // than the title or author locks the book against automatic
  // updates; a title or author only change leaves the lock alone,
  // so the book still refreshes.
  const sets = [];
  const params = [];
  if (titleChanged || authorChanged) {
    sets.push("title = ?", "author = ?", "title_key = ?", "author_key = ?");
    params.push(title, author, titleKey, authorKey);
  }
  if (description !== (row.description || "")) {
    sets.push("description = ?");
    params.push(description);
  }
  if (publishedDate !== (row.published_date || "")) {
    sets.push("published_date = ?");
    params.push(publishedDate);
  }
  if (pageCount !== row.page_count) {
    sets.push("page_count = ?");
    params.push(pageCount);
  }
  if (publisher !== (row.publisher || "")) {
    sets.push("publisher = ?");
    params.push(publisher);
  }
  if (yearChanged) {
    sets.push("year = ?");
    params.push(year);
  }
  if (isbnChanged) {
    sets.push("isbn = ?");
    params.push(isbn);
  }
  if (languageChanged) {
    sets.push("language = ?");
    params.push(language);
  }
  if (seriesName !== oldSeriesName) {
    sets.push("series_name = ?");
    params.push(seriesName);
  }
  if (seriesPosition !== oldSeriesPosition) {
    sets.push("series_position = ?");
    params.push(seriesPosition);
  }
  if (newGenres !== oldGenres) {
    sets.push("genres = ?");
    params.push(newGenres);
  }
  if (otherChanged && !row.locked) {
    sets.push("locked = ?");
    params.push(1);
  }
  sets.push("updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now')");
  await env.DB.prepare("UPDATE books SET " + sets.join(", ") + " WHERE id = ?").bind(...params, id).run();
  let newFilename = null;
  if ((titleChanged || authorChanged) && row.dropbox_path) {
    newFilename = standardizedFilename(title, author, row.filename || "");
    await env.DB.prepare(
      "INSERT INTO pending_renames (book_id, old_path, new_filename, created_at) VALUES (?, ?, ?, datetime('now'))"
    ).bind(id, row.dropbox_path, newFilename).run();
  }
  return jsonResponse({ ok: true, new_filename: newFilename, locked: otherChanged ? 1 : (row.locked ? 1 : 0), year: hasYear ? year : oldYear, isbn: hasIsbn ? isbn : (row.isbn || ""), language: hasLanguage ? language : (row.language || "") });
}

async function handleSetLocked(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const locked = body.locked === true || body.locked === 1 || body.locked === "1" ? 1 : 0;
  const row = await env.DB.prepare("SELECT id FROM books WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  await env.DB.prepare(
    "UPDATE books SET locked = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?"
  ).bind(locked, id).run();
  return jsonResponse({ ok: true, locked: locked });
}

// Deleting a book is two-phase, because the Worker cannot reach
// Dropbox directly: the book leaves the library at once, and the
// nightly sync moves its file to the review for deletion folder.
// The local cover goes with the book, and any list or rename rows
// for it are cleared too. Works on locked books as well: deleting
// is not an update to pulled fields.
async function handleDeleteBook(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad book id." }, 400);
  const row = await env.DB.prepare(
    "SELECT id, cover_url, dropbox_id, dropbox_path, filename FROM books WHERE id = ?"
  ).bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "Book not found." }, 404);
  const oldKey = localCoverKey(row.cover_url);
  if (oldKey && env.COVERS) {
    try {
      await env.COVERS.delete(oldKey);
    } catch (err) {
      // A leftover cover is harmless; the delete still goes ahead.
    }
  }
  await env.DB.prepare("DELETE FROM list_items WHERE book_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM pending_renames WHERE book_id = ?").bind(id).run();
  let queued = false;
  if (row.dropbox_path) {
    await env.DB.prepare(
      "INSERT INTO pending_deletes (book_id, dropbox_id, dropbox_path, filename, deleted_at) VALUES (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))"
    ).bind(id, row.dropbox_id || "", row.dropbox_path, row.filename || "").run();
    queued = true;
  }
  await env.DB.prepare("DELETE FROM books WHERE id = ?").bind(id).run();
  return jsonResponse({ ok: true, queued: queued });
}

async function handleCoverGet(env, key) {
  if (!/^[0-9]+-[0-9a-f]{12}\.(jpg|png|webp)$/.test(key)) {
    return new Response("Not found", { status: 404 });
  }
  if (!env.COVERS) return new Response("Cover storage is not set up yet.", { status: 500 });
  const obj = await env.COVERS.get(key);
  if (!obj) return new Response("Not found", { status: 404 });
  const ext = key.slice(key.lastIndexOf(".") + 1);
  const contentType = ext === "jpg" ? "image/jpeg" : ext === "png" ? "image/png" : "image/webp";
  return new Response(obj.body, {
    headers: {
      "Content-Type": contentType,
      "Cache-Control": "public, max-age=31536000, immutable",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

function cleanListName(value) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, 60);
}

function isUniqueError(err) {
  return err && String(err.message || "").indexOf("UNIQUE") >= 0;
}

async function handleListCreate(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const name = cleanListName(body.name);
  if (!name) return jsonResponse({ ok: false, error: "Give the list a name of 1 to 60 characters." }, 400);
  const dupe = await env.DB.prepare(
    "SELECT id FROM lists WHERE name COLLATE NOCASE = ?"
  ).bind(name).first();
  if (dupe) return jsonResponse({ ok: false, error: "That list already exists." }, 400);
  let id = 0;
  try {
    const result = await env.DB.prepare(
      "INSERT INTO lists (name, created_at) VALUES (?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))"
    ).bind(name).run();
    id = result && result.meta ? result.meta.last_row_id : 0;
  } catch (err) {
    if (isUniqueError(err)) {
      return jsonResponse({ ok: false, error: "That list already exists." }, 400);
    }
    throw err;
  }
  if (!id) {
    const row = await env.DB.prepare(
      "SELECT id FROM lists WHERE name COLLATE NOCASE = ?"
    ).bind(name).first();
    id = row ? row.id : 0;
  }
  return jsonResponse({ ok: true, id: id, name: name });
}

async function handleListRename(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad list id." }, 400);
  const name = cleanListName(body.name);
  if (!name) return jsonResponse({ ok: false, error: "Give the list a name of 1 to 60 characters." }, 400);
  const row = await env.DB.prepare("SELECT id FROM lists WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "List not found." }, 404);
  const dupe = await env.DB.prepare(
    "SELECT id FROM lists WHERE name COLLATE NOCASE = ? AND id != ?"
  ).bind(name, id).first();
  if (dupe) return jsonResponse({ ok: false, error: "That list already exists." }, 400);
  try {
    await env.DB.prepare("UPDATE lists SET name = ? WHERE id = ?").bind(name, id).run();
  } catch (err) {
    if (isUniqueError(err)) {
      return jsonResponse({ ok: false, error: "That list already exists." }, 400);
    }
    throw err;
  }
  return jsonResponse({ ok: true });
}

async function handleListDelete(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const id = validId(body.id);
  if (!id) return jsonResponse({ ok: false, error: "Bad list id." }, 400);
  const row = await env.DB.prepare("SELECT id FROM lists WHERE id = ?").bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: "List not found." }, 404);
  await env.DB.prepare("DELETE FROM list_items WHERE list_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM lists WHERE id = ?").bind(id).run();
  return jsonResponse({ ok: true });
}

async function handleListAdd(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const listId = validId(body.list_id);
  const bookId = validId(body.book_id);
  if (!listId || !bookId) {
    return jsonResponse({ ok: false, error: "Bad list or book id." }, 400);
  }
  const list = await env.DB.prepare("SELECT id FROM lists WHERE id = ?").bind(listId).first();
  if (!list) return jsonResponse({ ok: false, error: "List not found." }, 400);
  const book = await env.DB.prepare("SELECT id FROM books WHERE id = ?").bind(bookId).first();
  if (!book) return jsonResponse({ ok: false, error: "Book not found." }, 400);
  const existing = await env.DB.prepare(
    "SELECT position FROM list_items WHERE list_id = ? AND book_id = ?"
  ).bind(listId, bookId).first();
  if (existing) return jsonResponse({ ok: true, already: true });
  const maxRow = await env.DB.prepare(
    "SELECT COALESCE(MAX(position), -1) AS m FROM list_items WHERE list_id = ?"
  ).bind(listId).first();
  const position = (maxRow ? maxRow.m : -1) + 1;
  await env.DB.prepare(
    "INSERT INTO list_items (list_id, book_id, position) VALUES (?, ?, ?)"
  ).bind(listId, bookId, position).run();
  return jsonResponse({ ok: true });
}

async function handleListRemove(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const listId = validId(body.list_id);
  const bookId = validId(body.book_id);
  if (!listId || !bookId) {
    return jsonResponse({ ok: false, error: "Bad list or book id." }, 400);
  }
  await env.DB.prepare(
    "DELETE FROM list_items WHERE list_id = ? AND book_id = ?"
  ).bind(listId, bookId).run();
  return jsonResponse({ ok: true });
}

async function handleListMove(env, request) {
  const body = await readJson(request);
  if (!body || typeof body !== "object") return badBody();
  const listId = validId(body.list_id);
  const bookId = validId(body.book_id);
  if (!listId || !bookId) {
    return jsonResponse({ ok: false, error: "Bad list or book id." }, 400);
  }
  const direction = body.direction;
  if (direction !== "up" && direction !== "down") {
    return jsonResponse({ ok: false, error: "Direction must be up or down." }, 400);
  }
  const res = await env.DB.prepare(
    "SELECT book_id FROM list_items WHERE list_id = ? ORDER BY position ASC, book_id ASC"
  ).bind(listId).all();
  const items = (res.results || []).map(function (r) { return r.book_id; });
  const idx = items.indexOf(bookId);
  // Not in the list, or already at the end: nothing to move.
  if (idx === -1) return jsonResponse({ ok: true });
  const other = direction === "up" ? idx - 1 : idx + 1;
  if (other < 0 || other >= items.length) return jsonResponse({ ok: true });
  const tmp = items[idx];
  items[idx] = items[other];
  items[other] = tmp;
  // Rewrite positions from the new order, so a swap stays correct
  // even if two rows ever shared a position value.
  for (let i = 0; i < items.length; i++) {
    await env.DB.prepare(
      "UPDATE list_items SET position = ? WHERE list_id = ? AND book_id = ?"
    ).bind(i, listId, items[i]).run();
  }
  return jsonResponse({ ok: true });
}

// A simple book glyph: a filled rounded square with an open book.
const ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="2" y="2" width="60" height="60" rx="14" fill="#2b1d12"/><path d="M32 20c-3.5-3-9-4-15-3v28c6-1 11.5 0 15 3c3.5-3 9-4 15-3V17c-6-1-11.5 0-15 3z" fill="#d9a441"/><path d="M32 20v28" stroke="#2b1d12" stroke-width="2"/></svg>';

const MANIFEST = {
  name: "Bookshelf",
  short_name: "Bookshelf",
  start_url: "/",
  display: "standalone",
  background_color: "#17100a",
  theme_color: "#2b1d12",
  icons: [
    { src: "/icon.svg", sizes: "any", type: "image/svg+xml" },
  ],
};

const SERVICE_WORKER = `
const CACHE = "bookshelf-v28";
const STATIC = ["/", "/manifest.json", "/icon.svg"];
self.addEventListener("install", function (event) {
  event.waitUntil(
    caches.open(CACHE).then(function (c) { return c.addAll(STATIC); }).then(function () { return self.skipWaiting(); })
  );
});
self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) { return caches.delete(k); }));
    }).then(function () { return self.clients.claim(); })
  );
});
self.addEventListener("fetch", function (event) {
  if (event.request.method !== "GET") return;
  var url = new URL(event.request.url);
  // API calls are network-first, so the shelves are never stale.
  if (url.pathname.indexOf("/api/") === 0) {
    event.respondWith(
      fetch(event.request).catch(function () { return caches.match(event.request); })
    );
    return;
  }
  // Page visits are network-first, so a device that just unlocked
  // never gets served the gate page out of the cache. Offline, the
  // cached page is the fallback.
  if (event.request.mode === "navigate") {
    event.respondWith(
      fetch(event.request).then(function (resp) {
        if (resp && resp.ok && url.origin === self.location.origin) {
          var copy = resp.clone();
          caches.open(CACHE).then(function (c) { c.put(event.request, copy); });
        }
        return resp;
      }).catch(function () { return caches.match("/"); })
    );
    return;
  }
  // Everything else is cache-first, with new pages saved as they load.
  event.respondWith(
    caches.match(event.request).then(function (hit) {
      if (hit) return hit;
      return fetch(event.request).then(function (resp) {
        if (resp && resp.ok && url.origin === self.location.origin) {
          var copy = resp.clone();
          caches.open(CACHE).then(function (c) { c.put(event.request, copy); });
        }
        return resp;
      }).catch(function () {
        if (event.request.mode === "navigate") return caches.match("/");
        return new Response("", { status: 504 });
      });
    })
  );
});
`;

function pageHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Bookshelf</title>
<link rel="manifest" href="/manifest.json">
<meta name="theme-color" content="#2b1d12">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #17100a; color: #f2e8d5; }
  .wrap { max-width: 720px; margin: 0 auto; padding: 16px 14px 48px; }
  h1 { font-size: 28px; margin: 4px 0 10px; color: #f7ecd7; }
  h2 { font-size: 20px; margin: 0 0 10px; color: #f7ecd7; }
  h3 { font-size: 16px; margin: 16px 0 4px; color: #d9a441; }
  .titlerow { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .topbtns { display: flex; gap: 8px; }
  button { font-family: inherit; cursor: pointer; }
  .btn { padding: 9px 14px; font-size: 15px; font-weight: 600; border-radius: 8px; border: 1px solid #4a3220; background: #2b1d12; color: #f2e8d5; }
  .btn.primary { background: #d9a441; border-color: #d9a441; color: #241708; }
  .btn:disabled { opacity: .55; cursor: default; }
  .btn.small { padding: 6px 10px; font-size: 14px; }
  .btn.danger { background: #4a1e1e; border-color: #6b2f2f; color: #f2d9d9; }
  a.btn { display: inline-block; text-decoration: none; text-align: center; }
  input[type="search"], input[type="text"], select { width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid #4a3220; background: #241a10; color: #f2e8d5; font-size: 16px; }
  input[type="search"] { margin-bottom: 10px; }
  .searchrow { display: flex; gap: 8px; margin-bottom: 10px; }
  .searchrow input[type="search"] { flex: 1; min-width: 0; margin-bottom: 0; }
  .searchrow .btn { flex: none; }
  .filterspanel { border: 1px solid #4a3220; border-radius: 10px; background: #241a10; padding: 12px; margin-bottom: 10px; }
  .filterspanel[hidden] { display: none; }
  .ctrlrow { display: flex; gap: 10px; align-items: flex-end; margin-bottom: 10px; }
  .ctrlrow label { flex: 1; display: block; font-size: 14px; color: #c9b69a; min-width: 0; }
  .ctrlrow label select { margin-top: 4px; }
  .ctrlrow .btn { flex: none; }
  .chips { display: flex; gap: 8px; margin-bottom: 10px; }
  .chip { flex: 1; padding: 8px 4px; border-radius: 999px; border: 1px solid #4a3220; background: #241a10; color: #c9b69a; font-size: 15px; font-weight: 600; }
  .chip.active { background: #d9a441; border-color: #d9a441; color: #241708; }
  .muted { color: #c9b69a; font-size: 14px; }
  p, li { line-height: 1.5; }
  .notice { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); z-index: 60; width: calc(100% - 24px); max-width: 640px; padding: 10px 12px; border-radius: 8px; margin: 0; background: #1e3a24; border: 1px solid #2f6b3a; color: #d9f2dd; font-size: 15px; box-shadow: 0 4px 12px rgba(0,0,0,.5); }
  .notice.error { background: #3a1e1e; border-color: #6b2f2f; color: #f2d9d9; }
  #loading, #loadError { text-align: center; padding: 24px 0; color: #c9b69a; font-size: 16px; }
  .shelf { margin: 18px 0 6px; }
  .shelfhead { margin: 0; padding: 9px 12px; font-size: 17px; background: linear-gradient(#7a5230, #5a3a20); color: #f7ecd7; border-radius: 8px 8px 0 0; border: 1px solid #3a2413; border-bottom: 0; }
  .shelfhead .count { font-weight: 400; color: #e8d3ac; font-size: 14px; }
  .shelfbody { border: 1px solid #3a2413; border-top: 0; background: #20150c; padding: 8px; }
  .shelfboard { height: 10px; background: linear-gradient(#8a5f36, #5a3a20); border: 1px solid #3a2413; border-top: 0; border-radius: 0 0 6px 6px; box-shadow: 0 4px 8px rgba(0,0,0,.45); }
  .jumpto { display: flex; flex-wrap: wrap; gap: 4px; margin: 0 0 12px; }
  .jumpbtn { min-width: 28px; padding: 5px 6px; border-radius: 6px; border: 1px solid #4a3220; background: #241a10; color: #f2e8d5; font-size: 14px; font-weight: 600; }
  .jumpbtn:disabled { opacity: .35; cursor: default; }
  .topbtn { position: fixed; right: 14px; bottom: 16px; z-index: 20; padding: 10px 14px; border-radius: 999px; border: 1px solid #d9a441; background: #d9a441; color: #241708; font-size: 15px; font-weight: 700; box-shadow: 0 4px 12px rgba(0,0,0,.5); }
  .topbtn[hidden] { display: none; }
  .listpos { width: 56px; flex: none; padding: 6px 8px; border-radius: 8px; border: 1px solid #4a3220; background: #241a10; color: #f2e8d5; font-size: 15px; text-align: center; }
  .aboutsec > h3 { cursor: pointer; }
  .aboutsec > h3::after { content: " \\25be"; color: #c9b69a; }
  .aboutsec.collapsed > h3::after { content: " \\25b8"; color: #c9b69a; }
  .aboutsec.collapsed > p { display: none; }
  .btn.active { background: #d9a441; border-color: #d9a441; color: #241708; }
  .viewrow { display: flex; gap: 8px; margin-bottom: 10px; }
  .spineshelf { margin: 18px 0 6px; }
  .plaque { display: block; width: fit-content; margin: 0 auto 8px; padding: 5px 18px; font-size: 15px; font-weight: 700; color: #3a2413; background: linear-gradient(#e8c96a, #c9a13a); border: 1px solid #8a6d1f; border-radius: 4px; box-shadow: 0 2px 5px rgba(0,0,0,.5); text-align: center; }
  .spinebody { border: 1px solid #3a2413; background: #20150c; padding: 10px 0 0; overflow: hidden; }
  .spinerow { display: flex; gap: 2px; align-items: flex-end; }
  .spine { position: relative; width: 36px; flex: none; border: 1px solid rgba(0,0,0,.45); border-radius: 3px 3px 0 0; padding: 3px 0; overflow: hidden; }
  .spinepat-bands { background-image: linear-gradient(to bottom, transparent 10px, rgba(232,201,106,.9) 10px, rgba(232,201,106,.9) 12px, transparent 12px), linear-gradient(to bottom, transparent calc(100% - 16px), rgba(232,201,106,.9) calc(100% - 16px), rgba(232,201,106,.9) calc(100% - 14px), transparent calc(100% - 14px)); }
  .spinepat-chevrons { background-image: repeating-linear-gradient(45deg, rgba(0,0,0,.20) 0 5px, transparent 5px 11px); }
  .spinepat-dots { background-image: radial-gradient(rgba(255,255,255,.28) 1.3px, transparent 1.4px); background-size: 9px 9px; }
  .spinepat-twotone { background-image: linear-gradient(to bottom, rgba(255,255,255,.22) 0 34%, transparent 34%); }
  .spinetext { writing-mode: vertical-rl; text-orientation: mixed; display: block; height: 100%; overflow: hidden; }
  .spinetitle { display: block; font-size: 13px; font-weight: 700; color: #f7ecd7; white-space: nowrap; margin-left: 3px; text-shadow: 0 1px 2px rgba(0,0,0,.65); }
  .spineauthor { display: block; font-size: 11px; color: #e8d3ac; white-space: nowrap; text-shadow: 0 1px 2px rgba(0,0,0,.65); }
  .spinecheck { position: absolute; bottom: 4px; left: 50%; transform: translateX(-50%); width: 16px; height: 16px; border-radius: 50%; background: rgba(36, 23, 8, .9); color: #8fce7a; font-size: 11px; font-weight: 700; display: flex; align-items: center; justify-content: center; border: 1px solid #8fce7a; }
  .flipoverlay { position: fixed; inset: 0; z-index: 38; display: flex; align-items: center; justify-content: center; background: rgba(0,0,0,.5); }
  .flipoverlay[hidden] { display: none; }
  .flipstage { perspective: 1200px; }
  .flipcard { width: 210px; height: 315px; position: relative; transform-style: preserve-3d; transition: transform .55s ease; transform: translateY(60px) scale(.8) rotateY(180deg); }
  .flipcard.open { transform: translateY(0) scale(1) rotateY(0deg); }
  .flipface { position: absolute; inset: 0; backface-visibility: hidden; -webkit-backface-visibility: hidden; border-radius: 6px; overflow: hidden; }
  .flipfront { padding: 0; border: 1px solid #3a2413; background: #2b1d12; display: block; width: 100%; height: 100%; }
  .flipfront img { width: 100%; height: 100%; object-fit: cover; display: block; }
  .flipback { transform: rotateY(180deg); border: 1px solid rgba(0,0,0,.45); display: flex; }
  .flipback .spinetext { padding: 10px 0; }
  .flipback .spinetitle { font-size: 19px; }
  .flipback .spineauthor { font-size: 15px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(110px, 1fr)); gap: 10px; }
  .coverbox { padding: 0; border: 1px solid #3a2413; border-radius: 6px; overflow: hidden; background: #2b1d12; aspect-ratio: 2 / 3; position: relative; display: block; width: 100%; }
  .coverbox img { width: 100%; height: 100%; object-fit: cover; display: block; }
  .nocover { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px; padding: 10px; text-align: center; }
  .nctitle { font-size: 14px; font-weight: 600; color: #f2e8d5; }
  .ncauthor { font-size: 12px; color: #c9b69a; }
  .overlay { position: fixed; inset: 0; z-index: 40; display: flex; align-items: flex-start; justify-content: center; padding: 18px 12px; overflow-y: auto; }
  .overlay[hidden] { display: none; }
  #listsOverlay { z-index: 30; }
  #aboutOverlay { z-index: 35; }
  #seriesOverlay { z-index: 45; }
  #deleteOverlay { z-index: 55; }
  .backdrop { position: fixed; inset: 0; background: rgba(0,0,0,.65); }
  .panel { position: relative; width: 100%; max-width: 640px; background: #241a10; border: 1px solid #4a3220; border-radius: 12px; padding: 16px; margin: auto 0; }
  .covercheck { position: absolute; top: 6px; right: 6px; width: 22px; height: 22px; border-radius: 50%; background: rgba(36, 23, 8, .88); color: #8fce7a; font-size: 14px; font-weight: 700; display: flex; align-items: center; justify-content: center; border: 1px solid #8fce7a; }
  .detailcover { width: 110px; border-radius: 8px; display: block; margin: 0; }
  .detailtitle { font-size: 22px; margin: 12px 0 4px; }
  .detailauthor { font-size: 16px; color: #c9b69a; margin: 0 0 12px; }
  .detailtitlewrap { display: flex; align-items: flex-start; gap: 10px; }
  .detailtitlewrap .detailtitle { flex: 1; min-width: 0; }
  .detailtitlewrap .btn { flex: none; margin-top: 10px; }
  .editinput { width: 100%; box-sizing: border-box; margin: 6px 0; }
  .editarea { width: 100%; box-sizing: border-box; margin: 6px 0; resize: vertical; }
  .editfile { margin: 6px 0; }
  .coverpaste { border: 1px dashed #4a3220; border-radius: 6px; padding: 8px 10px; margin: 6px 0; min-height: 22px; color: #c9b69a; }
  .coverpaste:focus { outline: 2px solid #d9a441; outline-offset: 1px; }
  .coverpreview { display: flex; align-items: center; gap: 10px; margin-top: 8px; }
  .coverpreview[hidden] { display: none; }
  .coverpreview img { width: 48px; height: 72px; object-fit: cover; border-radius: 4px; border: 1px solid #4a3220; display: block; }
  .coverpreview span { color: #c9b69a; font-size: 14px; }
  .lockednote { background: #2e2113; border: 1px solid #4a3220; border-radius: 8px; padding: 10px 12px; margin: 12px 0 0; font-size: 14px; color: #c9b69a; }
  .lockednote .btn { margin-left: 8px; }
  .editbtns { display: flex; gap: 8px; margin: 8px 0 12px; }
  .genrepicker { position: relative; margin: 6px 0; }
  .genrefield { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-height: 44px; padding: 6px 10px; background: #2b1d12; border: 1px solid #4a3220; border-radius: 6px; cursor: pointer; box-sizing: border-box; }
  .genrefield:focus { outline: 2px solid #d9a441; outline-offset: 1px; }
  .genrechip { display: inline-flex; align-items: center; gap: 2px; padding: 3px 4px 3px 9px; background: #d9a441; color: #241708; border-radius: 999px; font-size: 14px; font-weight: 600; }
  .genrechipx { background: transparent; border: 0; color: #241708; font-size: 15px; font-weight: 700; line-height: 1; padding: 2px 5px; cursor: pointer; }
  .genrefieldhint { color: #c9b69a; font-size: 15px; }
  .genrechev { margin-left: auto; color: #c9b69a; font-size: 16px; flex: none; }
  .genrepanel { position: absolute; top: calc(100% + 4px); left: 0; right: 0; z-index: 5; max-height: 260px; overflow-y: auto; background: #241a10; border: 1px solid #4a3220; border-radius: 8px; box-shadow: 0 8px 20px rgba(0,0,0,.6); padding: 4px 0; }
  .genrepanel[hidden] { display: none; }
  .genrenote { padding: 6px 12px; color: #c9b69a; font-size: 13px; }
  .genrerow { display: flex; align-items: center; }
  .genrename { flex: 1; min-width: 0; text-align: left; background: transparent; border: 0; color: #f2e8d5; font-size: 15px; padding: 8px 12px; cursor: pointer; }
  .genrename:hover { background: #33220f; }
  .genrename:disabled { cursor: default; color: #8fce7a; }
  .genrerow.disabled .genrename:disabled { color: #8a7a63; }
  .genrecheck { color: #8fce7a; font-weight: 700; }
  .genreexp { flex: none; background: transparent; border: 0; color: #c9b69a; font-size: 13px; padding: 8px 10px; cursor: pointer; }
  .genrerow.gensub .genrename { padding-left: 28px; font-size: 14px; }
  .genrepanelfoot { display: flex; justify-content: flex-end; padding: 6px 8px; border-top: 1px solid #33220f; }
  .detailtop { display: flex; gap: 12px; align-items: flex-start; }
  .detailcoverwrap { flex: none; }
  .detailmain { flex: 1; min-width: 0; }
  .detailsection { overflow: hidden; }
  .detailsection[data-section="edit"] { overflow: visible; }
  .detailunder { }
  .detailmain .detailtitle { margin-top: 0; }
  .detailmain .detailtitlewrap .btn { margin-top: 0; }
  .detailmain .stars { font-size: 28px; }
  .ratingrow { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .ratingrow .stars { flex: none; }
  .ratingrow .btn { flex: none; }
  @media (min-width: 560px) {
    .detailtop { gap: 16px; }
    .detailcover { width: 150px; }
    .detailmain .stars { font-size: 34px; }
  }
  .desc { line-height: 1.5; }
  .detailtop + .desc { margin-top: 14px; }
  .detailunder + .desc { margin-top: 14px; }
  .inlinerow { display: flex; align-items: center; gap: 8px; }
  .fieldlabel.inline { margin-bottom: 0; flex: none; }
  select.narrowselect { width: auto; min-width: 110px; flex: none; }
  .linkrow { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
  .srclink { color: #d9a441; font-size: 15px; }
  .metarow { display: block; margin: 8px 0; font-size: 15px; }
  .metalabel { display: block; color: #c9b69a; font-size: 13px; margin-bottom: 1px; }
  @media (min-width: 560px) {
    .metarow { display: flex; gap: 8px; margin: 6px 0; }
    .metalabel { flex: none; width: 110px; font-size: 15px; margin-bottom: 0; }
  }
  .detailactions { margin-top: 16px; display: flex; flex-direction: column; gap: 14px; }
  .deleterow { margin-top: 4px; padding-top: 14px; border-top: 1px solid #33220f; }
  .fieldlabel { font-size: 14px; color: #c9b69a; margin-bottom: 4px; display: block; }
  .stars { position: relative; display: inline-block; font-size: 34px; line-height: 1; letter-spacing: 2px; }
  .starbg { color: #4a3220; }
  .starfg { position: absolute; left: 0; top: 0; overflow: hidden; color: #d9a441; white-space: nowrap; }
  .starbtns { position: absolute; inset: 0; display: flex; }
  .starbtns button { flex: 1; min-width: 0; background: transparent; border: 0; padding: 0; margin: 0; cursor: pointer; }
  .createrow { display: flex; gap: 8px; margin: 10px 0; }
  .createrow input { flex: 1; min-width: 0; }
  .createrow .btn { flex: none; }
  .listrow { display: flex; align-items: center; justify-content: space-between; gap: 10px; width: 100%; text-align: left; padding: 12px 10px; background: transparent; border: 0; border-bottom: 1px solid #33220f; color: #f2e8d5; font-size: 16px; font-weight: 600; }
  .listbtns { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 10px 0; }
  .listbook { display: flex; align-items: center; gap: 10px; padding: 8px 0; border-bottom: 1px solid #33220f; }
  .listthumb { width: 40px; height: 60px; object-fit: cover; border-radius: 4px; flex: none; background: #2b1d12; border: 1px solid #3a2413; }
  .listthumb.empty { display: block; }
  .listbooktitle { flex: 1; min-width: 0; text-align: left; background: transparent; border: 0; color: #f2e8d5; font-size: 16px; font-weight: 600; padding: 8px 0; }
  .serieslink { background: transparent; border: 0; color: #d9a441; font-size: 15px; font-weight: 600; padding: 0; cursor: pointer; text-align: left; }
  .seriesinfo { flex: 1; min-width: 0; }
  .seriesmeta { display: block; color: #c9b69a; font-size: 13px; margin-top: 2px; }
  .picker { margin: 10px 0; }
  .pickerrow { display: flex; align-items: center; gap: 10px; padding: 8px 0; border-bottom: 1px solid #33220f; }
  .pickertitle { flex: 1; min-width: 0; font-size: 15px; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
<header>
  <div class="titlerow">
    <h1>Bookshelf</h1>
    <div class="topbtns">
      <button type="button" class="btn" id="listsBtn">Lists</button>
      <button type="button" class="btn" id="aboutBtn">About</button>
    </div>
  </div>
  <div class="viewrow">
    <button type="button" class="btn active" id="spineView">Spine</button>
    <button type="button" class="btn" id="coverView">Cover</button>
  </div>
  <div class="searchrow">
    <input type="search" id="search" placeholder="Search title or author" aria-label="Search title or author">
    <button type="button" class="btn" id="filtersBtn" aria-expanded="false">Filters</button>
  </div>
  <div id="filtersPanel" class="filterspanel" hidden>
    <div class="ctrlrow">
      <label>Sort
        <select id="sortSel">
          <option value="title">Title</option>
          <option value="author-last">Author (last name)</option>
          <option value="author-first">Author (first name)</option>
          <option value="genre">Genre</option>
          <option value="release">Release date</option>
          <option value="added">Date added</option>
        </select>
      </label>
      <button type="button" class="btn" id="dirBtn">Ascending</button>
    </div>
    <div class="chips" role="group" aria-label="Reader filter">
      <button type="button" class="chip active" data-reader="All">All</button>
      <button type="button" class="chip" data-reader="Randy">Randy</button>
      <button type="button" class="chip" data-reader="Lisa">Lisa</button>
    </div>
    <div class="ctrlrow">
      <label>Genre
        <select id="genreSel"><option value="">All genres</option></select>
      </label>
      <label>Read
        <select id="readSel">
          <option value="all">All</option>
          <option value="read">Read</option>
          <option value="unread">Unread</option>
        </select>
      </label>
    </div>
    <button type="button" class="btn" id="filtersClose">Close</button>
  </div>
  <p id="countLine" class="muted"></p>
</header>
<main>
  <div id="notice" class="notice" hidden></div>
  <div id="loading">Loading your books...</div>
  <div id="loadError" hidden>
    <p>Could not load the books. Check your connection and try again.</p>
    <button type="button" class="btn primary" id="retryBtn">Try again</button>
  </div>
  <div id="empty" hidden><p class="muted">No books match your search or filters.</p></div>
  <div id="jumpto" class="jumpto" role="group" aria-label="Jump to"></div>
  <div id="shelves"></div>
</main>
</div>

<button type="button" id="topBtn" class="topbtn" hidden>Back to top</button>

<div id="detailOverlay" class="overlay" hidden>
  <div class="backdrop"></div>
  <div class="panel" role="dialog" aria-modal="true" aria-label="Book details">
    <div id="detailBody"></div>
  </div>
</div>

<div id="listsOverlay" class="overlay" hidden>
  <div class="backdrop"></div>
  <div class="panel" role="dialog" aria-modal="true" aria-label="Lists">
    <div id="listsBody"></div>
  </div>
</div>

<div id="seriesOverlay" class="overlay" hidden>
  <div class="backdrop"></div>
  <div class="panel" role="dialog" aria-modal="true" aria-label="Series">
    <div id="seriesBody"></div>
  </div>
</div>

<div id="deleteOverlay" class="overlay" hidden>
  <div class="backdrop"></div>
  <div class="panel" role="dialog" aria-modal="true" aria-label="Delete this book">
    <div id="deleteBody">
      <h2>Delete this book?</h2>
      <p><span id="deleteTitle"></span></p>
      <p>This removes the book from Bookshelf at once. Its file in Dropbox moves to the review for deletion folder at the next nightly check, so you can still get it back from there.</p>
      <div class="editbtns"><button type="button" class="btn danger" data-action="confirm-delete-book">Delete</button>
      <button type="button" class="btn" data-action="cancel-delete-book">Cancel</button></div>
    </div>
  </div>
</div>

<div id="aboutOverlay" class="overlay" hidden>
  <div class="backdrop"></div>
  <div class="panel" role="dialog" aria-modal="true" aria-label="About Bookshelf">
    <button type="button" class="btn" id="aboutClose">Close</button>
    <h2>About Bookshelf</h2>
    <input type="search" id="aboutSearch" placeholder="Search help" aria-label="Search help">
    <p class="muted" id="aboutNoMatch" hidden>No matches in the help.</p>
    <p>Bookshelf is the shelf for the books in the house. It shows every book that has been loaded in, with its cover, details, and a link to the file in Dropbox. Use the search box at the top to find a topic, and tap a heading to open or close its section.</p>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Back button</h3>
    <p>On a phone, the back button steps back one screen at a time instead of closing Bookshelf. It closes whatever is on top first, such as the genre picker, the edit form, a delete confirmation, the series view, a book's details, Lists, About, the Filters popup, or a flipped-up cover, then steps back through the screens you came from, and only leaves Bookshelf from the shelves with nothing open. The Close, Cancel, and All lists buttons do the same thing as back, so the next back press never reopens something you already closed or does nothing. Pressing back in the edit form cancels the edit, the same as tapping Cancel, so save first if you want to keep your changes. Your search, filters, sort, and place in a list stay as you left them when you step back.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Views</h3>
    <p>Bookshelf has two views, Spine and Cover. It opens on Spine view. Use the Spine and Cover buttons under Lists and About to switch. Bookshelf shows the book covers in a grid in Cover view. A book with no cover shows its title and author inside its box instead. Tap any cover to open the book.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Shelves</h3>
    <p>Books are grouped into shelves. Each shelf has a heading and a count. What the shelves group by depends on the sort you pick. Sorting by author groups books by the first letter of the author name, the same as sorting by title groups by the first letter of the title's first significant word, ignoring A, An, and The at the start. In Spine view the shelves are packed with spines instead, and each shelf has a plaque showing the range of books on it.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Spine view</h3>
    <p>Spine view shows the books as shelves of spines, like books on a real shelf. Each spine shows the title and author on two lines. Each spine also carries one of four designs, gold bands, chevrons, dots, or a two-tone top, picked per book and kept the same every time you open the app. Each shelf is packed full, with the spines sharing its width exactly so no space is left at the end. A brass plaque in the middle at the top of the shelf shows the first and last books on it, for example AB - AL. The range follows the sort you picked. The labels are short, two to four letters from the first significant word, spelling the word out and reaching into the next word when titles share a word, as in STAR T - STAR W. A shelf filled by one series shows the series name and its book numbers instead. Tap a spine and the book slides out of the shelf and turns around to show its cover. Tap the cover to open the book's details. Tap anywhere else, or press the back button, to put the book back on the shelf.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Sorting</h3>
    <p>The Sort box in the Filters popup offers Title, Author (last name), Author (first name), Genre, Release date, and Date added. Title sorting ignores a leading A, An, or The, reads a leading number as words, so 1984 files under N, and ignores punctuation, so Don't files as Dont. Author (last name) sorts by the last word of the author name. Genre sorting uses the first genre listed for a book, and each book sits on one shelf only. Release date uses the published date, or the year when no full date is known. Date added uses the day the book was added. The Ascending and Descending button flips the order.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Search</h3>
    <p>The search box matches words in the title or the author name. Clear it to see all books again.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Filters</h3>
    <p>The search box stays on the page. Tap Filters to open the rest of the controls: Sort, Ascending and Descending, the All, Randy, and Lisa reader buttons, the Genre box, and the Read box. Tap Filters again, tap Close, tap outside the box, or press the back button to close it. Randy shows books marked for Randy and books marked for All. Lisa shows books marked for Lisa and books marked for All. The Genre box lists 31 genres in alphabetical order. Picking one narrows the shelves to books in that genre and its subgenres, so Fiction includes Historical Fiction, Classics, and Magical Realism. The Read box shows all books, only books marked Read, or only books not yet read.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Jump to and back to top</h3>
    <p>The jump-to row under the search box has the letters A to Z and a hash for the rest. Tap a letter to jump to the books starting with that letter. It works in both views. The letters follow the sort, so a book starting with A, An, or The sits under the letter of its first significant word. When you have scrolled down the page, a Back to top button appears at the bottom right. Tap it to go back to the top. The Back to top button also appears in the Lists view when you have scrolled down a list.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Book details</h3>
    <p>Tap any book to open its details. The cover sits on the left, with the title, the series name when the book belongs to a series, your rating with the Read button beside the stars, the Google rating with its number of ratings in brackets when one is known, the Hardcover rating with its number of ratings in brackets when one is known, release date, year when a full date is also known, pages, genres, publisher, ISBN when one is known, and language when one is known beside it, in that order, while they fit. A section that would run past the bottom of the cover moves under the cover whole, with the sections after it, so a label and its value never split apart. The description comes right after the last field, under the cover. Then come the Reader dropdown, the List dropdown with its + button, and the Dropbox and source links. Tap Edit beside the title to change the book's details: the title, author, series name, book number, cover photo, description, release date, year, pages, publisher, ISBN, language, and genres. Tap Refresh beside Edit to look the book up again on the internet and update its details and cover. Changing the series name or book number turns automatic updates off for the book, the same as changing any other field except the title or author. Saving updates the book at once, and the Dropbox file is renamed to match on the next nightly check when the title or author changed. Tap Close, or press the back button, to go back to the shelves. Pressing back while editing cancels the edit first, the same as tapping Cancel.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Series</h3>
    <p>When a book belongs to a series, its details show the series name beside the word Series, with the book number after it when one is known. Tap the series name to see every book in the series in book-number order, with books that have no number at the end in release-date order. Tap a book there to open its details, and press the back button to return to the series. Books that are not in a series show no Series row.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Editing details and automatic updates</h3>
    <p>Covers are saved in Bookshelf itself, so they load fast and keep working even if the site they came from takes the picture down. To change a cover, tap Edit and choose a photo from your device, or click the paste box under the cover photo and paste an image, up to 5 MB. When you change anything other than the title or author, Bookshelf stops refreshing that book's details automatically, so your changes are never overwritten. The details show a note when updates are off for a book, with a button to turn them back on. Changing only the title or author still refreshes the book's details. Books with no cover get one filled in overnight when a cover is found for them.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Deleting a book</h3>
    <p>To remove a book, open its details and tap Delete this book at the bottom. Bookshelf asks you to confirm first. The book leaves your shelves at once, and its file in Dropbox moves to the review for deletion folder at the next nightly check, so you can still get it back from there until you delete it yourself.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Star ratings</h3>
    <p>In the details, tap the stars to give a book your own rating, from half a star to five stars in half star steps. Tap the first half star again to remove your rating. Your rating is separate from the Google rating and the Hardcover rating. The Hardcover rating appears when the Google rating has fewer than 50 votes, so a thin rating gets a second opinion from Hardcover's readers.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Read marks and dates</h3>
    <p>The Read button in the details marks a book as read and remembers the date it was marked. A check mark means you have read the book. It shows as a small badge on the cover, and as a small check on the spine in Spine view. Tap the button again to clear the mark.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Reader field</h3>
    <p>The Reader dropdown in the details says who the book is for: Randy, Lisa, or All. It sits beside the word Reader. Change it and it saves at once. The book's file in Dropbox moves to the matching folder at the next nightly check.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Lists</h3>
    <p>The Lists button opens your own lists. Create a list with a name, then open it and use Add books to search the shelves and add books to it. In Edit mode you can move books up or down and remove them. Each book shows its position number: type new numbers and tap Save order to reorder the list, and a blank or invalid number leaves that book where it was. Rename changes the name. Delete removes the list, not the books. A book can sit in as many lists as you like. In a book's details, pick a list from the List dropdown and tap + to add the book to it. The back button steps back from a book to its list, from a list to all your lists, and then to the shelves.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Dropbox links</h3>
    <p>When a book has a file in Dropbox, its details show a small Open in Dropbox button. Next to it is a link to Open Library, Google Books, or Hardcover, whichever the book's details came from. The Dropbox link opens the file in a new tab so you can read or download it.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Passcode</h3>
    <p>Bookshelf asks for a passcode the first time you visit on a device. Once you enter it, the device is remembered for a year, so you only enter it once per device.</p></section>
    <section class="aboutsec collapsed" data-about-section><h3 class="abouthead">Installing the app on a phone</h3>
    <p>On a phone, open Bookshelf in the browser, then use the browser menu and choose Add to Home screen or Install app. It then opens full screen like any other app, with its own icon.</p></section>
  </div>
</div>

<div id="flipOverlay" class="flipoverlay" hidden>
  <div class="flipstage"><div class="flipcard" id="flipCard"></div></div>
</div>

<script>
var state = {
  books: [],
  lists: [],
  search: "",
  sort: "title",
  dir: "asc",
  reader: "All",
  genre: "",
  readFilter: "all",
  view: "spine",
  detailId: null
};
var listView = { selectedId: null, edit: false, picker: false, pickerQuery: "", renaming: false, confirmingDelete: false };
var noticeTimer = null;

function $(id) { return document.getElementById(id); }

// ---- Back button / history (v28, Dec 28, 2026) ----
// Randy: pressing the phone back button shut the app instead of
// going back a screen, the same fix as My Fitness v40. Every screen
// and popup is a history entry carrying a snapshot of what is
// showing (view, Filters, flipped cover, book details and its edit
// form and genre picker, Lists and its modes, series, delete
// confirmation, About), so system back walks back through them in
// order and only leaves the app from the shelves with nothing open.
//
// A close the user makes with a button (Close, Cancel, All lists,
// tapping outside, Escape) rewrites the current entry to what is
// showing after the close and marks the closed screen's entries
// dead, all at once, so the next back press skips straight past
// them: it never reopens something already closed and never lands
// on a screen that is already showing (a dead press). A screen
// closed underneath a newer one (the Filters popup when Lists
// opens, the flipped cover when its details open, Edit mode when
// Done is tapped with the picker still open) is only marked dead,
// and back skips it the same way. Forward reopens screens from
// their snapshots, except dead ones, which it skips back over.
var navStack = [];
var navDepth = 0;
var flipBookId = null;

// What each screen contains, so closing it also retires the
// entries of the screens inside it.
var NAV_CONTAINS = {
  detail: ["detail", "edit", "genre"],
  edit: ["edit", "genre"],
  lists: ["lists", "list", "listEdit", "listPicker", "listRename", "listDeleteConfirm"],
  list: ["list", "listEdit", "listPicker", "listRename", "listDeleteConfirm"]
};

function navSnapshot() {
  var listsOpen = !$("listsOverlay").hidden;
  var detailOpen = !$("detailOverlay").hidden && state.detailId !== null;
  return {
    view: state.view,
    filters: !$("filtersPanel").hidden,
    flipId: flipBookId,
    detailId: detailOpen ? state.detailId : null,
    editing: detailOpen ? !!detailEditing : false,
    genre: detailOpen && detailEditing ? !!genrePanelOpen : false,
    listsOpen: listsOpen,
    listId: listsOpen ? listView.selectedId : null,
    listEdit: listsOpen ? !!listView.edit : false,
    listPicker: listsOpen ? !!listView.picker : false,
    listRename: listsOpen ? !!listView.renaming : false,
    listDeleteConfirm: listsOpen ? !!listView.confirmingDelete : false,
    series: $("seriesOverlay").hidden ? null : seriesName,
    deleteId: $("deleteOverlay").hidden ? null : deleteBookId,
    about: !$("aboutOverlay").hidden
  };
}

function navUrl() { return location.pathname + location.search + location.hash; }

function navPush(kind) {
  navStack.length = navDepth + 1;
  navDepth++;
  navStack[navDepth] = { kind: kind, dead: false, snap: navSnapshot() };
  try { history.pushState({ bsDepth: navDepth }, "", navUrl()); } catch (e) { /* history unavailable: in-app buttons still work */ }
}

// The user closed a screen themselves: the screen is already gone
// from the page, so rewrite the current entry to match and retire
// the closed screen's entries. No traversal happens here, so a
// fast tap on the next book can never be undone by a late popstate.
function navClose(kind) {
  var contains = NAV_CONTAINS[kind] || [kind];
  for (var d = navDepth; d >= 1; d--) {
    var entry = navStack[d];
    if (entry && !entry.dead && entry.kind === kind) {
      for (var i = d; i <= navDepth; i++) {
        if (navStack[i] && contains.indexOf(navStack[i].kind) !== -1) navStack[i].dead = true;
      }
      break;
    }
  }
  if (navStack[navDepth]) navStack[navDepth].snap = navSnapshot();
  try { history.replaceState({ bsDepth: navDepth }, "", navUrl()); } catch (e) { /* see navPush */ }
}

// Show exactly what a snapshot says, changing only what differs, so
// an edit form, a typed list position, or a picker search that is
// still on screen underneath is never rebuilt and lost.
function navApply(snap) {
  if (snap.view !== state.view) {
    state.view = snap.view;
    $("coverView").classList.toggle("active", snap.view === "cover");
    $("spineView").classList.toggle("active", snap.view === "spine");
    render();
  }
  setFiltersOpenRaw(snap.filters);
  if (snap.listsOpen) {
    var listsChanged = $("listsOverlay").hidden ||
      listView.selectedId !== snap.listId || !!listView.edit !== snap.listEdit ||
      !!listView.picker !== snap.listPicker || !!listView.renaming !== snap.listRename ||
      !!listView.confirmingDelete !== snap.listDeleteConfirm;
    var kept = listsChanged ? captureListInputs() : null;
    listView.selectedId = snap.listId;
    listView.edit = snap.listEdit;
    listView.picker = snap.listPicker;
    listView.renaming = snap.listRename;
    listView.confirmingDelete = snap.listDeleteConfirm;
    $("listsOverlay").hidden = false;
    if (listsChanged) { renderLists(); restoreListInputs(kept); }
  } else {
    $("listsOverlay").hidden = true;
  }
  $("aboutOverlay").hidden = !snap.about;
  if (snap.flipId !== null && snap.flipId !== undefined && bookById(snap.flipId)) {
    if ($("flipOverlay").hidden || flipBookId !== snap.flipId) openFlipRaw(snap.flipId);
  } else {
    closeFlipRaw(false);
  }
  if (snap.detailId !== null && snap.detailId !== undefined && bookById(snap.detailId)) {
    if ($("detailOverlay").hidden || state.detailId !== snap.detailId) {
      openDetailRaw(snap.detailId, snap.editing);
    } else if (!!detailEditing !== snap.editing) {
      detailEditing = snap.editing;
      editGenres = snap.editing ? validPickedGenres(bookById(snap.detailId).genres) : null;
      genreExpanded = {};
      genrePanelOpen = false;
      renderDetail();
    }
    if (snap.editing) setGenrePanelRaw(snap.genre);
  } else {
    closeDetailRaw();
  }
  if (snap.series) {
    if ($("seriesOverlay").hidden || seriesName !== snap.series) {
      seriesName = snap.series;
      renderSeries();
      $("seriesOverlay").hidden = false;
    }
  } else {
    closeSeriesRaw();
  }
  var deleteBook = snap.deleteId !== null && snap.deleteId !== undefined ? bookById(snap.deleteId) : null;
  if (deleteBook) openDeleteBookRaw(deleteBook);
  else closeDeleteBookRaw();
  updateTopBtn();
}

// Typed-but-unsaved Lists inputs, kept across a back step that
// re-renders the list (closing the picker, say, while position
// numbers are typed in Edit mode).
function captureListInputs() {
  var kept = { positions: {} };
  var name = $("newListName");
  if (name) kept.newListName = name.value;
  var rename = $("renameInput");
  if (rename) kept.renameInput = rename.value;
  document.querySelectorAll("#listsBody .listpos").forEach(function (inp) {
    kept.positions[inp.getAttribute("data-book-id")] = inp.value;
  });
  return kept;
}

function restoreListInputs(kept) {
  if (!kept) return;
  var name = $("newListName");
  if (name && kept.newListName !== undefined) name.value = kept.newListName;
  var rename = $("renameInput");
  if (rename && kept.renameInput !== undefined) rename.value = kept.renameInput;
  document.querySelectorAll("#listsBody .listpos").forEach(function (inp) {
    var v = kept.positions[inp.getAttribute("data-book-id")];
    if (v !== undefined) inp.value = v;
  });
}

function navInit() {
  navDepth = 0;
  navStack = [{ kind: "root", dead: false, snap: navSnapshot() }];
  try { history.replaceState({ bsDepth: 0 }, "", navUrl()); } catch (e) { /* see navPush */ }
}

window.addEventListener("popstate", function (event) {
  var st = event.state || {};
  var depth = typeof st.bsDepth === "number" ? st.bsDepth : null;
  var entry = depth !== null ? navStack[depth] : null;
  if (!entry) {
    // An entry this page load did not create (a reload left older
    // entries behind, or the hash was set from outside). Land on
    // the shelves, or keep stepping back if already there.
    if (JSON.stringify(navSnapshot()) === JSON.stringify(navStack[0].snap)) {
      if (depth === null || depth > 0) history.back();
      return;
    }
    navDepth = 0;
    navApply(navStack[0].snap);
    return;
  }
  navDepth = depth;
  // Skip entries the user already closed, and entries showing
  // exactly what is already on screen, so one back press always
  // changes something, or leaves the app from the shelves.
  if (entry.dead || JSON.stringify(entry.snap) === JSON.stringify(navSnapshot())) {
    history.back();
    return;
  }
  navApply(entry.snap);
});

function esc(value) {
  return String(value === null || value === undefined ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function safeCover(url) {
  if (typeof url !== "string") return "";
  var u = url.trim();
  if (/^https?:\\/\\//i.test(u)) return u;
  // Covers saved in Bookshelf itself live under /covers/ with a
  // key of book id, hash, and extension.
  if (/^\\/covers\\/[0-9]+-[0-9a-f]{12}\\.(jpg|png|webp)$/.test(u)) return u;
  return "";
}

// Languages are stored as three-letter codes; the map gives the
// display name, and a code with no name shows as-is.
var LANGUAGE_NAMES = {
  eng: "English", fre: "French", spa: "Spanish", ger: "German",
  tur: "Turkish", por: "Portuguese", pol: "Polish", ita: "Italian",
  chi: "Chinese", cat: "Catalan", rus: "Russian", heb: "Hebrew",
  dut: "Dutch", rum: "Romanian", jpn: "Japanese", syc: "Syriac"
};
function languageName(code) {
  var c = String(code || "").trim().toLowerCase();
  if (!c) return "";
  return LANGUAGE_NAMES[c] || String(code || "").trim();
}

function dropboxUrl(path) {
  if (!path) return "";
  var parts = String(path).split("/").filter(function (p) { return p.length > 0; });
  if (!parts.length) return "";
  return "https://www.dropbox.com/preview/" + parts.map(function (p) { return encodeURIComponent(p); }).join("/");
}

// Link to the site the book's details came from, when that is known:
// Open Library for books enriched there, Google Books for books from
// Google Books or the Watch List, Hardcover for books enriched there
// (linked by ISBN through Hardcover's own redirect, when one is known).
// Anything else has no source link.
function sourceLink(book) {
  var q = encodeURIComponent(((book.title || "") + " " + (book.author || "")).trim());
  if (book.enriched === "openlibrary") return { label: "Open Library", url: "https://openlibrary.org/search?q=" + q };
  if (book.enriched === "watchlist" || book.enriched === "googlebooks") return { label: "Google Books", url: "https://books.google.com/books?q=" + q };
  if (book.enriched === "hardcover") {
    var isbn = String(book.isbn || "").replace(/[^0-9Xx]/g, "");
    if (isbn) return { label: "Hardcover", url: "https://hardcover.app/edition/isbn/" + isbn };
    return null;
  }
  return null;
}

// Spelling out a leading number the way it is usually said, so
// numbers file with the words: 1984 reads as nineteen eighty-four,
// 2001 as two thousand one, 1491 as fourteen ninety-one, and 1004
// as ten oh four. Four-digit years read in pairs, except 2000 to
// 2009 which read as two thousand. Anything with no sensible spoken
// form keeps its digits.
var NUMBER_ONES = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"];
var NUMBER_TENS = ["", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"];

function twoDigitWords(n) {
  if (n < 20) return NUMBER_ONES[n];
  var t = Math.floor(n / 10), o = n % 10;
  return NUMBER_TENS[t] + (o ? "-" + NUMBER_ONES[o] : "");
}

function spellNumber(n) {
  if (n !== Math.floor(n) || n < 0 || n > 999999) return null;
  if (n < 100) return twoDigitWords(n);
  if (n < 1000) {
    var h = Math.floor(n / 100), r = n % 100;
    return NUMBER_ONES[h] + " hundred" + (r ? " " + twoDigitWords(r) : "");
  }
  if (n < 10000) {
    if (n >= 2000 && n < 2010) {
      var o = n % 10;
      return "two thousand" + (o ? " " + NUMBER_ONES[o] : "");
    }
    var pair1 = Math.floor(n / 100), pair2 = n % 100;
    var second = pair2 === 0 ? "hundred" : (pair2 < 10 ? "oh " + NUMBER_ONES[pair2] : twoDigitWords(pair2));
    return twoDigitWords(pair1) + " " + second;
  }
  var th = Math.floor(n / 1000), rest = n % 1000;
  var head = spellNumber(th);
  if (!head) return null;
  return head + " thousand" + (rest ? " " + spellNumber(rest) : "");
}

function sortTitleOf(book) {
  var t = String(book.title || "").trim();
  // Leading articles do not count: A, An and The are skipped, but
  // only when the article is a whole word, so Annihilation and
  // Another Day keep their An.
  t = t.replace(/^(a|an|the)\\s+/i, "");
  // A leading number reads as words, so 1984 files under Ni.
  var m = t.match(/^(\\d+)/);
  if (m) {
    var spelled = spellNumber(parseInt(m[1], 10));
    if (spelled) t = spelled + t.slice(m[1].length);
  }
  // Punctuation and symbols do not count when alphabetizing, so
  // Don't files as Dont.
  return t.replace(/[^a-zA-Z0-9 ]/g, "").replace(/\\s+/g, " ").trim();
}

function lastNameOf(book) {
  var a = String(book.author || "").trim();
  if (!a) return "";
  var words = a.split(/\\s+/);
  return words[words.length - 1];
}

function firstGenreOf(book) {
  if (book.genres && book.genres.length) return String(book.genres[0]);
  return "";
}

// Randy's genre table: the 31 genres in the Filters popup, listed
// alphabetically, and the subgenre each stored genre belongs to. A
// filter match is hierarchical, not substring: Fiction matches
// Historical Fiction, Classics and Magical Realism, but not Detective
// Fiction, which belongs to Mystery & Crime.
var GENRES = [
  "Action & Adventure",
  "Arts & Culture",
  "Biography & Memoir",
  "Business & Economics",
  "Children's Books",
  "Education & Reference",
  "Family & Relationships",
  "Fantasy",
  "Fiction",
  "Food & Cooking",
  "Graphic Literature",
  "Health & Wellness",
  "History",
  "Horror",
  "Humour",
  "Mystery & Crime",
  "Non-Fiction",
  "Poetry & Drama",
  "Politics & Society",
  "Psychology & Philosophy",
  "Religion & Spirituality",
  "Romance",
  "Satire",
  "Science & Nature",
  "Science Fiction",
  "Self-Help & Personal Development",
  "Sports & Recreation",
  "Thriller & Suspense",
  "Travel & Geography",
  "Western",
  "Young Adult",
];

var SUBGENRE_PARENT = {
  "adventure": "Action & Adventure",
  "ancient history": "History",
  "architecture and design": "Arts & Culture",
  "art and photography": "Arts & Culture",
  "astronomy": "Science & Nature",
  "autobiography": "Biography & Memoir",
  "biography": "Biography & Memoir",
  "business": "Business & Economics",
  "canadian history": "History",
  "christianity": "Religion & Spirituality",
  "classics": "Fiction",
  "comics": "Graphic Literature",
  "communication": "Self-Help & Personal Development",
  "contemporary fiction": "Fiction",
  "contemporary romance": "Romance",
  "cookbooks": "Food & Cooking",
  "cosmic horror": "Horror",
  "cozy mystery": "Mystery & Crime",
  "current affairs": "Politics & Society",
  "cyberpunk": "Science Fiction",
  "dark fantasy": "Fantasy",
  "detective fiction": "Mystery & Crime",
  "domestic thriller": "Thriller & Suspense",
  "drama and plays": "Poetry & Drama",
  "dystopian": "Science Fiction",
  "early readers": "Children's Books",
  "economics": "Business & Economics",
  "education": "Education & Reference",
  "environment and climate": "Science & Nature",
  "epic fantasy": "Fantasy",
  "espionage": "Thriller & Suspense",
  "ethics": "Psychology & Philosophy",
  "fairy tales and folklore": "Fantasy",
  "film and television": "Arts & Culture",
  "finance and investing": "Business & Economics",
  "fitness": "Health & Wellness",
  "food writing": "Food & Cooking",
  "gothic horror": "Horror",
  "graphic novels": "Graphic Literature",
  "hard science fiction": "Science Fiction",
  "hard-boiled": "Mystery & Crime",
  "health": "Health & Wellness",
  "high fantasy": "Fantasy",
  "historical fiction": "Fiction",
  "historical romance": "Romance",
  "language and linguistics": "Education & Reference",
  "leadership and management": "Business & Economics",
  "legal thriller": "Mystery & Crime",
  "literary fiction": "Fiction",
  "magical realism": "Fiction",
  "manga": "Graphic Literature",
  "medical thriller": "Mystery & Crime",
  "medieval history": "History",
  "memoir": "Biography & Memoir",
  "mental wellness": "Health & Wellness",
  "middle grade": "Children's Books",
  "military fiction": "Action & Adventure",
  "military history": "History",
  "modern history": "History",
  "music": "Arts & Culture",
  "nature and wildlife": "Science & Nature",
  "outdoor recreation": "Sports & Recreation",
  "paranormal romance": "Romance",
  "parenting": "Family & Relationships",
  "personal growth": "Self-Help & Personal Development",
  "philosophy": "Psychology & Philosophy",
  "picture books": "Children's Books",
  "poetry": "Poetry & Drama",
  "police procedural": "Mystery & Crime",
  "political thriller": "Thriller & Suspense",
  "politics and government": "Politics & Society",
  "post-apocalyptic": "Science Fiction",
  "productivity": "Self-Help & Personal Development",
  "psychological horror": "Horror",
  "psychological thriller": "Thriller & Suspense",
  "psychology": "Psychology & Philosophy",
  "reference": "Education & Reference",
  "relationships": "Family & Relationships",
  "religion": "Religion & Spirituality",
  "romantic comedy": "Romance",
  "romantic suspense": "Romance",
  "science": "Science & Nature",
  "self-help": "Self-Help & Personal Development",
  "short stories": "Fiction",
  "social issues": "Politics & Society",
  "sociology": "Politics & Society",
  "space opera": "Science Fiction",
  "spirituality": "Religion & Spirituality",
  "sports": "Sports & Recreation",
  "supernatural horror": "Horror",
  "survival": "Action & Adventure",
  "suspense": "Thriller & Suspense",
  "sword and sorcery": "Fantasy",
  "technology": "Science & Nature",
  "time travel": "Science Fiction",
  "travel": "Travel & Geography",
  "travel memoir": "Travel & Geography",
  "true crime": "Mystery & Crime",
  "urban fantasy": "Fantasy",
  "western fiction": "Western",
  "ya contemporary": "Young Adult",
  "ya fantasy": "Young Adult",
  "ya romance": "Young Adult",
  "ya science fiction": "Young Adult",
};

function normGenre(s) {
  return String(s || "").toLowerCase().replace(/&/g, "and").replace(/'/g, "").replace(/\\s+/g, " ").trim();
}

function genreMatches(book, filter) {
  var f = normGenre(filter);
  var genres = book.genres || [];
  for (var i = 0; i < genres.length; i++) {
    var g = normGenre(genres[i]);
    if (g === f) return true;
    if (SUBGENRE_PARENT[g] && normGenre(SUBGENRE_PARENT[g]) === f) return true;
  }
  return false;
}

// Subgenres grouped under their level-1 genre, in canonical table
// spelling, for the edit form's two-level genre picker. The page has
// no copy of the server's GENRE_CANONICAL map, so the display name is
// derived from the subgenre key: capitalize each word, "and" becomes
// "&", and "ya" becomes "YA". That matches the table's spelling for
// all 104 subgenres today, and the harness re-checks it against the
// server map on every run, so a table change fails loudly instead of
// silently showing the wrong name.
function titleCaseGenre(s) {
  return String(s || "").split(" ").map(function (word) {
    if (word === "and") return "&";
    return word.split("-").map(function (part) {
      if (part === "ya") return "YA";
      return part.charAt(0).toUpperCase() + part.slice(1);
    }).join("-");
  }).join(" ");
}

var SUBGENRES_BY_PARENT = {};
Object.keys(SUBGENRE_PARENT).forEach(function (key) {
  var parent = SUBGENRE_PARENT[key];
  if (!SUBGENRES_BY_PARENT[parent]) SUBGENRES_BY_PARENT[parent] = [];
  SUBGENRES_BY_PARENT[parent].push(titleCaseGenre(key));
});
// Subgenres show alphabetically under their parent in the picker,
// like the level-1 genres themselves.
Object.keys(SUBGENRES_BY_PARENT).forEach(function (parent) {
  SUBGENRES_BY_PARENT[parent].sort();
});

// Every table value by its normalized name, for validating picks:
// the 31 level-1 genres plus the 104 subgenres in canonical spelling.
var GENRE_NAMES = {};
GENRES.forEach(function (g) { GENRE_NAMES[normGenre(g)] = g; });
Object.keys(SUBGENRE_PARENT).forEach(function (key) {
  GENRE_NAMES[normGenre(key)] = titleCaseGenre(key);
});

function releaseKeyOf(book) {
  var d = String(book.published_date || "").trim();
  if (d) return d;
  if (book.year) return String(book.year);
  return "";
}

function yearOfKey(key) {
  var m = String(key || "").match(/^(\\d{4})/);
  return m ? m[1] : "";
}

function releaseYearOf(book) { return yearOfKey(releaseKeyOf(book)); }
function addedYearOf(book) { return yearOfKey(String(book.added_at || "")); }

function sortKeyOf(book) {
  if (state.sort === "author-last") return lastNameOf(book);
  if (state.sort === "author-first") return String(book.author || "").trim();
  if (state.sort === "genre") return firstGenreOf(book);
  if (state.sort === "release") return releaseKeyOf(book);
  if (state.sort === "added") return String(book.added_at || "").trim();
  return sortTitleOf(book);
}

function cmpText(a, b) {
  var x = a.toLowerCase(), y = b.toLowerCase();
  if (x < y) return -1;
  if (x > y) return 1;
  return 0;
}

function sortBooks(list) {
  var sorted = list.slice();
  sorted.sort(function (a, b) {
    var ka = sortKeyOf(a), kb = sortKeyOf(b);
    if (!ka && kb) return 1;
    if (ka && !kb) return -1;
    var c = cmpText(ka, kb);
    if (c) return c;
    c = cmpText(sortTitleOf(a), sortTitleOf(b));
    if (c) return c;
    c = cmpText(String(a.author || ""), String(b.author || ""));
    if (c) return c;
    return a.id - b.id;
  });
  if (state.dir === "desc") sorted.reverse();
  return sorted;
}

function groupLabelOf(book) {
  if (state.sort === "author-last" || state.sort === "author-first") {
    var key = sortKeyOf(book);
    if (!key) return "No author";
    var ch = key.charAt(0).toUpperCase();
    if (ch < "A" || ch > "Z") return "#";
    return ch;
  }
  if (state.sort === "genre") return firstGenreOf(book) || "No genre";
  if (state.sort === "release") return releaseYearOf(book) || "No date";
  if (state.sort === "added") return addedYearOf(book) || "No date";
  var t = sortTitleOf(book);
  var ch = t ? t.charAt(0).toUpperCase() : "#";
  if (ch < "A" || ch > "Z") return "#";
  return ch;
}

function groupBooks(sorted) {
  var groups = [];
  var seen = {};
  sorted.forEach(function (book) {
    var label = groupLabelOf(book);
    if (!seen[label]) { seen[label] = []; groups.push({ label: label, books: seen[label] }); }
    seen[label].push(book);
  });
  return groups;
}

function filteredBooks() {
  var q = state.search.trim().toLowerCase();
  return state.books.filter(function (book) {
    if (q) {
      var hay = (String(book.title || "") + " " + String(book.author || "")).toLowerCase();
      if (hay.indexOf(q) === -1) return false;
    }
    if (state.reader === "Randy" && book.reader !== "Randy" && book.reader !== "All") return false;
    if (state.reader === "Lisa" && book.reader !== "Lisa" && book.reader !== "All") return false;
    if (state.genre && !genreMatches(book, state.genre)) return false;
    if (state.readFilter === "read" && !book.is_read) return false;
    if (state.readFilter === "unread" && book.is_read) return false;
    return true;
  });
}

function bookById(id) {
  for (var i = 0; i < state.books.length; i++) if (state.books[i].id === id) return state.books[i];
  return null;
}

function listById(id) {
  for (var i = 0; i < state.lists.length; i++) if (state.lists[i].id === id) return state.lists[i];
  return null;
}

function showNotice(msg, isError) {
  var n = $("notice");
  n.textContent = msg;
  n.className = isError ? "notice error" : "notice";
  n.hidden = false;
  if (noticeTimer) clearTimeout(noticeTimer);
  noticeTimer = setTimeout(function () { n.hidden = true; }, 5000);
}

function postJson(path, body) {
  return fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  }).then(function (resp) {
    if (resp.status === 403) { window.location.reload(); return Promise.reject(new Error("Please enter the passcode first.")); }
    return resp.json().catch(function () { return {}; }).then(function (data) {
      if (!resp.ok || !data.ok) throw new Error(data.error || "Something went wrong. Try again.");
      return data;
    });
  });
}

function refreshData() {
  return fetch("/api/list").then(function (resp) {
    if (resp.status === 403) { window.location.reload(); return null; }
    if (!resp.ok) throw new Error("Could not load the books. Try again.");
    return resp.json();
  }).then(function (data) {
    if (!data) return;
    state.books = data.books || [];
    state.lists = data.lists || [];
    if (state.genre && GENRES.indexOf(state.genre) === -1) state.genre = "";
    render();
    if (state.detailId !== null) renderDetail();
    if (!$("listsOverlay").hidden) renderLists();
  });
}

function renderGenreOptions() {
  var sel = $("genreSel");
  var current = state.genre;
  var html = '<option value="">All genres</option>';
  GENRES.forEach(function (g) {
    html += '<option value="' + esc(g) + '"' + (g === current ? " selected" : "") + ">" + esc(g) + "</option>";
  });
  sel.innerHTML = html;
}

function coverBoxHtml(book) {
  var cover = safeCover(book.cover_url);
  var html = '<button type="button" class="coverbox" data-book-id="' + book.id + '" aria-label="' + esc(book.title) + " by " + esc(book.author || "") + '">';
  if (cover) {
    html += '<img src="' + esc(cover) + '" alt="" loading="lazy">';
  } else {
    html += '<span class="nocover"><span class="nctitle">' + esc(book.title) + '</span><span class="ncauthor">' + esc(book.author || "") + "</span></span>";
  }
  if (book.is_read) html += '<span class="covercheck" aria-label="Read">&#10003;</span>';
  html += "</button>";
  return html;
}

var SPINE_COLORS = ["#7a3b2e", "#2e4a6b", "#3f5a3a", "#6b5a2e", "#5a2e5a", "#2e5a52", "#8a5a2e", "#4a3b2e", "#31456b", "#6b2e3a", "#3a5a6b", "#5a6b2e", "#71463a", "#39597a"];

// One hash per book, so a book always gets the same spine colour and
// height wherever it sits.
function spineHash(book) {
  var s = String(book.title || "") + "|" + String(book.author || "");
  var h = 0;
  for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return h;
}

function spineColor(book) { return SPINE_COLORS[spineHash(book) % SPINE_COLORS.length]; }

function spineHeight(book) { return 150 + (spineHash(book) % 31); }

var SPINE_DESIGNS = ["bands", "chevrons", "dots", "twotone"];

// One design per book, from the book id so it survives title and
// author edits and reloads. The id is scrambled with a Knuth
// multiplicative hash and read from the high bits, so sequential ids
// do not come out in a repeating cycle along the shelf. A book with
// no id falls back to the title hash, the same key as its colour.
function spineDesign(book) {
  var id = book ? book.id : null;
  var h;
  if (id === undefined || id === null || id === "") {
    h = spineHash(book);
  } else {
    h = (Math.floor(Number(id)) * 2654435761) >>> 0;
    h = h >>> 16;
  }
  return SPINE_DESIGNS[h % SPINE_DESIGNS.length];
}

function spineBoxHtml(book, width) {
  var w = width ? ";width:" + width.toFixed(3) + "px" : "";
  var html = '<button type="button" class="spine spinepat-' + spineDesign(book) + '" data-book-id="' + book.id + '" style="background-color:' + spineColor(book) + ";height:" + spineHeight(book) + "px" + w + '" aria-label="' + esc(book.title) + " by " + esc(book.author || "") + '">';
  html += '<span class="spinetext"><span class="spinetitle">' + esc(book.title) + '</span><span class="spineauthor">' + esc(book.author || "") + "</span></span>";
  if (book.is_read) html += '<span class="spinecheck" aria-label="Read">&#10003;</span>';
  html += "</button>";
  return html;
}

// Exact-fill spine layout for one shelf body width. The spines on a
// full shelf share the body width exactly, so spines plus 2px gaps
// equal the body width with no leftover space at the end. One more
// spine fits than at the old 36px width, so the spines come out a
// little thinner. Never thinner than 32px, so the two-line spine text
// stays readable: if one more would go under 32px, fit one fewer
// instead. The 32px floor below that only bites on a screen too
// narrow for four readable spines, which no real phone reaches.
function spineLayoutFor(bodyW) {
  var per = Math.max(4, Math.floor((bodyW + 2) / 38));
  var count = per + 1;
  var width = (bodyW - 2 * (count - 1)) / count;
  if (width < 32) {
    count = per;
    width = (bodyW - 2 * (count - 1)) / count;
  }
  if (width < 32) width = 32;
  return { count: count, width: width };
}

// The layout for the shelf on this screen. The shelf body has no
// padding on its sides (10px on top only), inside a wrap with 14px of
// padding on each side, so the spines run to the body's left and
// right edges. Without a measurable layout (for example in a test)
// the full width desktop shelf is used.
function spineLayout() {
  var w = 0;
  var wrap = document.querySelector(".wrap");
  if (wrap && wrap.clientWidth) w = wrap.clientWidth - 28;
  else if (window.innerWidth) w = Math.min(window.innerWidth - 28, 692);
  if (!w || w < 100) w = 692;
  var layout = spineLayoutFor(w);
  layout.bodyW = w;
  return layout;
}

// How many spines fit across one shelf.
function spinesPerShelf() {
  return spineLayout().count;
}

// How wide each spine is on a full shelf.
function spineWidth() {
  return spineLayout().width;
}

function chunkShelves(sorted, per) {
  var n = per || spinesPerShelf();
  var chunks = [];
  for (var i = 0; i < sorted.length; i += n) chunks.push(sorted.slice(i, i + n));
  return chunks;
}

// The plaque key is what a shelf range is read from: the sort key for
// title, author and genre sorts, the year for date sorts.
function plaqueKeyOf(book) {
  if (state.sort === "release") return releaseYearOf(book);
  if (state.sort === "added") return addedYearOf(book);
  var k = sortKeyOf(book);
  return k || groupLabelOf(book);
}

// Words of a sort key, split on spaces.
function keyWords(key) {
  return String(key || "").trim().split(/\\s+/).filter(function (w) { return !!w; });
}

// Shortest prefix length, at least minLen, that tells word A from
// word B. When one word is the start of the other, the longer word's
// full length is the answer.
function labelPrefixLen(a, b, minLen) {
  var A = String(a || "").toLowerCase(), B = String(b || "").toLowerCase();
  var max = Math.max(A.length, B.length);
  for (var k = minLen; k <= max; k++) {
    if (A.slice(0, k) !== B.slice(0, k)) return k;
  }
  return max;
}

// The two plaque endpoints for a shelf, from the first and last
// books' sort keys. The endpoints are short labels, never one letter:
// two to four letters of the first significant word, spelling the
// word out and reaching into the next word when the first words
// match, as in STAR T - STAR W. When the first words share their
// first two letters the label runs to four letters, as in DARK - DAWN.
function plaqueEndpoints(firstKey, lastKey) {
  var fw = keyWords(firstKey), lw = keyWords(lastKey);
  var s = 0;
  while (s < fw.length && s < lw.length && fw[s].toLowerCase() === lw[s].toLowerCase()) s++;
  var up = function (w) { return String(w || "").toUpperCase(); };
  if (s > 0) {
    var shared = fw.slice(0, s).map(up).join(" ");
    if (s >= fw.length && s >= lw.length) return [shared, shared];
    if (s >= fw.length) return [shared, shared + " " + up(lw[s].slice(0, 1))];
    if (s >= lw.length) return [shared + " " + up(fw[s].slice(0, 1)), shared];
    var L = labelPrefixLen(fw[s], lw[s], 1);
    return [shared + " " + up(fw[s].slice(0, L)), shared + " " + up(lw[s].slice(0, L))];
  }
  var len = labelPrefixLen(fw[0], lw[0], 2);
  if (fw[0].length >= 2 && lw[0].length >= 2 && fw[0].slice(0, 2).toLowerCase() === lw[0].slice(0, 2).toLowerCase()) {
    len = Math.max(len, 4);
    len = Math.min(len, Math.max(fw[0].length, lw[0].length));
  }
  var a = up(fw[0].slice(0, len)), b = up(lw[0].slice(0, len));
  if (a.length === 1 && fw.length > 1) a = a + " " + up(fw[1].slice(0, 1));
  if (b.length === 1 && lw.length > 1) b = b + " " + up(lw[1].slice(0, 1));
  return [a, b];
}

// A shelf filled by one series is labelled with the series name and
// its volume range instead of titles, when every book on it has a
// book number.
function seriesPlaque(chunk) {
  var name = chunk[0].series_name || "";
  if (!name) return null;
  var i, pos = [];
  for (i = 0; i < chunk.length; i++) {
    var p = chunk[i].series_position;
    if ((chunk[i].series_name || "") !== name || p === null || p === undefined || p === "") return null;
    pos.push(Number(p));
  }
  var lo = Math.min.apply(null, pos), hi = Math.max.apply(null, pos);
  return name.toUpperCase() + " " + String(lo) + " - " + String(hi);
}

// The plaque range for one shelf: first book to last book. Date sorts
// show the full year range instead.
function plaqueRangeFor(chunks, i) {
  var first = chunks[i][0];
  var last = chunks[i][chunks[i].length - 1];
  if (state.sort === "release" || state.sort === "added") {
    var start = plaqueKeyOf(first) || "No date";
    var end = plaqueKeyOf(last) || "No date";
    return start + " - " + end;
  }
  var series = seriesPlaque(chunks[i]);
  if (series) return series;
  var ends = plaqueEndpoints(plaqueKeyOf(first), plaqueKeyOf(last));
  return ends[0] + " - " + ends[1];
}

// First letters of the first and last book on a shelf, for the
// jump-to row: a letter jumps to the first shelf whose range holds it.
function rangeLoHi(chunk) {
  function firstLetter(key) {
    var ch = String(key || "").trim().charAt(0).toUpperCase();
    return (ch >= "A" && ch <= "Z") ? ch : "#";
  }
  var a = firstLetter(plaqueKeyOf(chunk[0]));
  var b = firstLetter(plaqueKeyOf(chunk[chunk.length - 1]));
  return { lo: a < b ? a : b, hi: a < b ? b : a };
}

function jumpLetterOf(label) {
  var ch = String(label || "").trim().charAt(0).toUpperCase();
  if (ch >= "A" && ch <= "Z") return ch;
  return "#";
}

// The jump-to row: a letter is on when some shelf holds it. In Spine
// view each shelf brings the first and last letters of its range, so
// a letter inside a shelf's range is on too; in Cover view each
// group is one letter already.
function renderJumpTo(groups) {
  var present = {};
  groups.forEach(function (g) {
    if (g.lo && g.hi) {
      if (g.lo === "#" || g.hi === "#") present["#"] = true;
      var loC = Math.max(g.lo.charCodeAt(0), 65), hiC = Math.min(g.hi.charCodeAt(0), 90);
      for (var c = loC; c <= hiC; c++) present[String.fromCharCode(c)] = true;
    } else {
      present[jumpLetterOf(g.label)] = true;
    }
  });
  var html = "";
  "#ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("").forEach(function (letter) {
    html += '<button type="button" class="jumpbtn" data-jump="' + letter + '"' + (present[letter] ? "" : " disabled") + ">" + letter + "</button>";
  });
  $("jumpto").innerHTML = html;
}

function render() {
  renderGenreOptions();
  var filtered = filteredBooks();
  var sorted = sortBooks(filtered);
  var total = state.books.length;
  if (filtered.length === total) {
    $("countLine").textContent = total === 1 ? "1 book." : total + " books.";
  } else {
    $("countLine").textContent = "Showing " + filtered.length + " of " + total + " books.";
  }
  $("empty").hidden = filtered.length !== 0;
  var html = "";
  if (state.view === "spine") {
    var layout = spineLayout();
    var chunks = chunkShelves(sorted, layout.count);
    var ranges = chunks.map(function (c, i) { return plaqueRangeFor(chunks, i); });
    var loHis = chunks.map(function (c) { return rangeLoHi(c); });
    renderJumpTo(chunks.map(function (c, i) { return { label: ranges[i], lo: loHis[i].lo, hi: loHis[i].hi, books: c }; }));
    chunks.forEach(function (chunk, i) {
      var loHi = loHis[i];
      html += '<section class="spineshelf"><div class="plaque" data-lo="' + esc(loHi.lo) + '" data-hi="' + esc(loHi.hi) + '">' + esc(ranges[i]) + "</div>";
      html += '<div class="spinebody"><div class="spinerow">';
      chunk.forEach(function (book) { html += spineBoxHtml(book, layout.width); });
      html += "</div></div>";
      html += '<div class="shelfboard"></div></section>';
    });
  } else {
    var groups = groupBooks(sorted);
    renderJumpTo(groups);
    groups.forEach(function (group) {
      html += '<section class="shelf"><h2 class="shelfhead">' + esc(group.label) + ' <span class="count">(' + group.books.length + ")</span></h2>";
      html += '<div class="shelfbody">';
      html += '<div class="grid">';
      group.books.forEach(function (book) { html += coverBoxHtml(book); });
      html += "</div>";
      html += "</div>";
      html += '<div class="shelfboard"></div></section>';
    });
  }
  $("shelves").innerHTML = html;
}

// ---- Detail overlay ----

function formatRating(r) {
  if (r === null || r === undefined) return "";
  return Number(r).toFixed(1);
}

function metaRow(label, value) {
  return '<div class="metarow"><span class="metalabel">' + esc(label) + '</span><span>' + esc(value) + "</span></div>";
}

function starStepsHtml(rating) {
  var pct = rating ? (rating / 5 * 100) : 0;
  var html = '<div class="stars" role="group" aria-label="My rating">';
  html += '<span class="starbg" aria-hidden="true">&#9733;&#9733;&#9733;&#9733;&#9733;</span>';
  html += '<span class="starfg" style="width: ' + pct + '%" aria-hidden="true">&#9733;&#9733;&#9733;&#9733;&#9733;</span>';
  html += '<span class="starbtns">';
  for (var i = 1; i <= 10; i++) {
    var v = (i / 2).toFixed(1);
    html += '<button type="button" data-action="set-rating" data-rating="' + v + '" aria-label="' + v + ' stars"></button>';
  }
  html += "</span></div>";
  return html;
}

function openDetailRaw(id, editing) {
  state.detailId = id;
  detailEditing = !!editing;
  editGenres = null;
  genreExpanded = {};
  genrePanelOpen = false;
  $("detailOverlay").hidden = false;
  renderDetail();
  if (window.requestAnimationFrame) window.requestAnimationFrame(layoutDetail);
}

function openDetail(id) {
  // Opening a book from the shelves also closes the Filters popup
  // (the tap lands outside it); retire its entry first so back
  // from the book goes to the shelves, not the popup.
  if (!$("filtersPanel").hidden) { setFiltersOpenRaw(false); navClose("filters"); }
  openDetailRaw(id, false);
  navPush("detail");
}

function closeDetailRaw() {
  state.detailId = null;
  detailEditing = false;
  editGenres = null;
  genreExpanded = {};
  genrePanelOpen = false;
  $("detailOverlay").hidden = true;
}

function closeDetail() {
  closeDetailRaw();
  navClose("detail");
}

var detailEditing = false;

// Genres picked in the open edit form (canonical names), the parents
// whose subgenres are expanded in the picker panel, and whether the
// panel is open. Reset whenever edit mode is entered or left, so one
// book's picks never leak into another's.
var editGenres = null;
var genreExpanded = {};
var genrePanelOpen = false;
var coverPreviewUrl = null;

// How many leading detail sections fit beside the cover. A section
// that would take the column past the bottom edge of the cover moves
// below the cover whole, with the sections after it, so a label and
// its value never split apart.
function splitDetailSections(coverHeight, sectionHeights) {
  var n = 0;
  var used = 0;
  for (var i = 0; i < sectionHeights.length; i++) {
    if (used + sectionHeights[i] > coverHeight) break;
    used += sectionHeights[i];
    n++;
  }
  return n;
}

// Move detail sections between the column beside the cover and the
// full-width area below it, using real rendered heights. Sections are
// measured back in the narrow column first, so the split follows the
// sizes on this screen. Runs after every detail render, again once the
// dialog is visible, again when the cover image finishes loading, and
// on resize while the dialog is open. It must only run while the
// dialog is visible: hidden, every height reads as zero and every
// section stays beside the cover.
function layoutDetail() {
  var body = $("detailBody");
  if (!body) return;
  var top = body.querySelector(".detailtop");
  var under = body.querySelector(".detailunder");
  if (!top || !under) return;
  var main = top.querySelector(".detailmain");
  var cover = top.querySelector(".detailcover");
  if (!main) return;
  var sections = Array.prototype.slice.call(body.querySelectorAll(".detailsection"));
  if (!sections.length) return;
  // Do not move sections while an edit field has focus. Re-parenting a
  // focused input dismisses the soft keyboard on a phone: opening the
  // keyboard fires a resize, which calls this again, so the layout
  // stays exactly where it is until the field is blurred. The first
  // placement is unaffected: renderDetail runs this before focus is set.
  // Every edit field id starts with "edit", so one check covers them all.
  var ae = document.activeElement;
  if (ae && ae.id && ae.id.indexOf("edit") === 0) return;
  sections.forEach(function (s) { main.appendChild(s); });
  var coverHeight = 0;
  if (cover) {
    coverHeight = cover.offsetHeight;
    if (!coverHeight) {
      var w = parseFloat(window.getComputedStyle(cover).width) || 110;
      coverHeight = w * 1.5;
    }
  }
  var heights = sections.map(function (s) { return s.offsetHeight; });
  var keep = splitDetailSections(coverHeight, heights);
  sections.slice(keep).forEach(function (s) { under.appendChild(s); });
}

function renderDetail() {
  var book = bookById(state.detailId);
  if (!book) { closeDetail(); return; }
  var html = "";
  html += '<button type="button" class="btn" data-action="close-detail">Close</button>';
  html += '<div class="detailtop">';
  var cover = safeCover(book.cover_url);
  html += '<div class="detailcoverwrap">';
  if (cover) html += '<img class="detailcover" src="' + esc(cover) + '" alt="">';
  html += "</div>";
  html += '<div class="detailmain">';
  if (detailEditing) {
    var releaseValue = String(book.published_date || "").trim() || (book.year ? String(book.year) : "");
    html += '<div class="detailsection" data-section="edit">';
    html += '<label class="fieldlabel" for="editTitle">Title</label>';
    html += '<input type="text" class="editinput" id="editTitle" maxlength="200" value="' + esc(book.title) + '">';
    html += '<label class="fieldlabel" for="editAuthor">Author</label>';
    html += '<input type="text" class="editinput" id="editAuthor" maxlength="120" value="' + esc(book.author || "") + '">';
    html += '<label class="fieldlabel" for="editSeries">Series name</label>';
    html += '<input type="text" class="editinput" id="editSeries" maxlength="200" value="' + esc(book.series_name || "") + '">';
    html += '<label class="fieldlabel" for="editSeriesPosition">Book number</label>';
    html += '<input type="text" class="editinput" id="editSeriesPosition" inputmode="decimal" maxlength="20" value="' + (book.series_position !== null && book.series_position !== undefined && book.series_position !== "" ? esc(String(book.series_position)) : "") + '">';
    html += '<label class="fieldlabel" for="editCover">Cover photo</label>';
    html += '<input type="file" class="editfile" id="editCover" accept="image/jpeg,image/png,image/webp">';
    html += '<div class="coverpaste" id="editCoverPaste" contenteditable="plaintext-only" tabindex="0" role="textbox" aria-label="Paste a cover image here.">' + COVER_PASTE_HINT + '</div>';
    html += '<div class="coverpreview" id="coverPreview" hidden><img id="coverPreviewImg" alt=""><span id="coverPreviewText">Pasted image</span></div>';
    html += '<p class="muted">A photo up to 5 MB. It replaces the cover and is saved in Bookshelf.</p>';
    html += '<label class="fieldlabel" for="editDescription">Description</label>';
    html += '<textarea class="editarea" id="editDescription" rows="4">' + esc(book.description || "") + '</textarea>';
    html += '<label class="fieldlabel" for="editRelease">Release date</label>';
    html += '<input type="text" class="editinput" id="editRelease" maxlength="40" value="' + esc(releaseValue) + '">';
    html += '<label class="fieldlabel" for="editYear">Year</label>';
    html += '<input type="number" class="editinput" id="editYear" min="1000" max="2100" step="1" value="' + (book.year ? String(book.year) : "") + '">';
    html += '<label class="fieldlabel" for="editPages">Pages</label>';
    html += '<input type="number" class="editinput" id="editPages" min="1" step="1" value="' + (book.page_count ? String(book.page_count) : "") + '">';
    html += '<label class="fieldlabel" for="editPublisher">Publisher</label>';
    html += '<input type="text" class="editinput" id="editPublisher" maxlength="200" value="' + esc(book.publisher || "") + '">';
    html += '<label class="fieldlabel" for="editIsbn">ISBN</label>';
    html += '<input type="text" class="editinput" id="editIsbn" maxlength="20" value="' + esc(book.isbn || "") + '">';
    html += '<label class="fieldlabel" for="editLanguage">Language</label>';
    html += '<input type="text" class="editinput" id="editLanguage" maxlength="40" value="' + esc(languageName(book.language || "")) + '">';
    html += '<label class="fieldlabel" id="editGenresLabel">Genres</label>';
    html += '<div class="genrepicker" id="editGenres">';
    html += '<div class="genrefield" id="genreField" role="button" tabindex="0" aria-haspopup="true" aria-expanded="false" aria-labelledby="editGenresLabel"><span class="genrechips" id="genreChips"></span><span class="genrefieldhint" id="genreFieldHint">Pick genres</span><span class="genrechev" aria-hidden="true">&#9662;</span></div>';
    html += '<div class="genrepanel" id="genrePanel" hidden></div>';
    html += '</div>';
    html += '<p class="muted">Pick up to 5 genres from the list.</p>';
    html += '<div class="editbtns"><button type="button" class="btn primary" data-action="save-details">Save</button>';
    html += '<button type="button" class="btn" data-action="cancel-title-author">Cancel</button></div>';
    html += "</div>";
  } else {
    html += '<div class="detailsection" data-section="title"><div class="detailtitlewrap"><h2 class="detailtitle">' + esc(book.title) + "</h2>";
    html += '<button type="button" class="btn small" data-action="refresh-book">Refresh</button>';
    html += '<button type="button" class="btn small" data-action="edit-title-author">Edit</button></div></div>';
    html += '<div class="detailsection" data-section="author"><p class="detailauthor">' + esc(book.author || "") + "</p></div>";
    // The Series row shows only when the book belongs to a series.
    // The name is a button that opens the series view.
    if (book.series_name) {
      html += '<div class="detailsection" data-section="series"><div class="metarow"><span class="metalabel">Series</span><span><button type="button" class="serieslink" data-action="open-series">' + esc(book.series_name) + "</button>";
      var pos = formatSeriesPosition(book.series_position);
      if (pos) html += ' <span class="muted">' + esc(pos) + "</span>";
      html += "</span></div></div>";
    }
  }
  var readLabel = book.is_read ? ("Read" + (book.read_on ? " on " + book.read_on : "")) : "Mark as read";
  html += '<div class="detailsection" data-section="rating"><div><span class="fieldlabel">My rating</span><div class="ratingrow">' + starStepsHtml(book.rating);
  html += '<button type="button" class="btn' + (book.is_read ? " primary" : "") + '" data-action="toggle-read" aria-pressed="' + (book.is_read ? "true" : "false") + '">' + esc(readLabel) + "</button></div>";
  html += "</div></div>";
  if (book.google_rating !== null && book.google_rating !== undefined) {
    var g = formatRating(book.google_rating);
    if (book.ratings_count) g += " (" + Number(book.ratings_count).toLocaleString("en-US") + ")";
    html += '<div class="detailsection" data-section="google">' + metaRow("Google rating", g) + "</div>";
  }
  if (book.hardcover_rating !== null && book.hardcover_rating !== undefined) {
    var h = formatRating(book.hardcover_rating);
    if (book.hardcover_ratings_count) h += " (" + Number(book.hardcover_ratings_count).toLocaleString("en-US") + ")";
    html += '<div class="detailsection" data-section="hardcover">' + metaRow("Hardcover rating", h) + "</div>";
  }
  var rel = String(book.published_date || "").trim() || (book.year ? String(book.year) : "");
  if (rel) html += '<div class="detailsection" data-section="release">' + metaRow("Release date", rel) + "</div>";
  // The Year row only shows when a full date is known too: with no
  // published date the Release date row already shows the year.
  if (book.year && String(book.published_date || "").trim()) html += '<div class="detailsection" data-section="year">' + metaRow("Year", String(book.year)) + "</div>";
  if (book.page_count) html += '<div class="detailsection" data-section="pages">' + metaRow("Pages", String(book.page_count)) + "</div>";
  if (book.genres && book.genres.length) html += '<div class="detailsection" data-section="genres">' + metaRow("Genres", book.genres.join(", ")) + "</div>";
  if (book.publisher) html += '<div class="detailsection" data-section="publisher">' + metaRow("Publisher", book.publisher) + "</div>";
  if (book.isbn) html += '<div class="detailsection" data-section="isbn">' + metaRow("ISBN", String(book.isbn)) + "</div>";
  if (book.language) html += '<div class="detailsection" data-section="language">' + metaRow("Language", languageName(book.language)) + "</div>";
  html += "</div>";
  html += "</div>";
  html += '<div class="detailunder"></div>';
  if (book.description) html += '<p class="desc">' + esc(book.description) + "</p>";
  if (book.locked) {
    html += '<p class="lockednote">Automatic updates off for this book. <button type="button" class="btn small" data-action="set-locked-off">Turn updates back on</button></p>';
  }
  html += '<div class="detailactions">';
  html += '<div class="inlinerow"><span class="fieldlabel inline">Reader</span><select id="detailReader" class="narrowselect">';
  ["Randy", "Lisa", "All"].forEach(function (r) {
    html += '<option value="' + r + '"' + (book.reader === r ? " selected" : "") + ">" + r + "</option>";
  });
  html += "</select></div>";
  html += '<div class="inlinerow"><span class="fieldlabel inline">List</span>';
  if (state.lists.length) {
    html += '<select id="detailListSel" class="narrowselect" aria-label="Choose a list">';
    state.lists.forEach(function (l) { html += '<option value="' + l.id + '">' + esc(l.name) + "</option>"; });
    html += "</select>";
    html += '<button type="button" class="btn small" data-action="add-to-list" aria-label="Add to list">+</button>';
  } else {
    html += '<select disabled class="narrowselect" aria-label="Choose a list"><option>No lists yet</option></select>';
    html += '<button type="button" class="btn small" disabled aria-label="Add to list">+</button>';
  }
  html += "</div>";
  if (!state.lists.length) html += '<p class="muted">No lists yet. Create one from the Lists view first.</p>';
  var db = dropboxUrl(book.dropbox_path);
  var src = sourceLink(book);
  if (db || src) {
    html += '<div class="linkrow">';
    if (db) html += '<a class="btn small" href="' + esc(db) + '" target="_blank" rel="noopener noreferrer">Open in Dropbox</a>';
    if (src) html += '<a class="srclink" href="' + esc(src.url) + '" target="_blank" rel="noopener noreferrer">' + esc(src.label) + "</a>";
    html += "</div>";
  }
  html += '<div class="deleterow"><button type="button" class="btn danger small" data-action="start-delete-book">Delete this book</button></div>';
  html += "</div>";
  // The form is rebuilt here, so drop any pasted-image preview from
  // the old form and its object URL with it.
  clearCoverPreview();
  $("detailBody").innerHTML = html;
  if (detailEditing) {
    if (editGenres === null) editGenres = validPickedGenres(book.genres);
    renderGenreChips();
    renderGenrePanel();
    setGenrePanel(genrePanelOpen);
    var pasteBox = $("editCoverPaste");
    if (pasteBox) {
      pasteBox.addEventListener("paste", handleCoverPaste);
      // The box only holds its hint text. If it is emptied, put the
      // hint back when it is left, so the box never sits blank.
      pasteBox.addEventListener("blur", function () {
        if (!pasteBox.textContent.trim()) pasteBox.textContent = COVER_PASTE_HINT;
      });
    }
    var coverInput = $("editCover");
    if (coverInput) coverInput.addEventListener("change", handleCoverFileChange);
  }
  layoutDetail();
  var coverImg = $("detailBody").querySelector(".detailcover");
  if (coverImg && !coverImg.complete) coverImg.addEventListener("load", layoutDetail);
}

// The genre picker in the edit form: the book's genres as removable
// chips, and a panel with the 28 level-1 genres, each expandable to
// its subgenres. Only table values can be picked, so a save can never
// be rejected for a bad genre. Picks are kept in editGenres and sent
// to the server as one comma-joined string, exactly what the old text
// input produced, so handleSetDetails needs no change. At most 5.
function validPickedGenres(list) {
  var out = [];
  (list || []).forEach(function (g) {
    var canonical = GENRE_NAMES[normGenre(g)];
    if (canonical && out.indexOf(canonical) === -1) out.push(canonical);
  });
  return out.slice(0, 5);
}

function renderGenreChips() {
  var wrap = $("genreChips");
  if (!wrap) return;
  var picked = editGenres || [];
  var html = "";
  picked.forEach(function (g) {
    html += '<span class="genrechip">' + esc(g) + '<button type="button" class="genrechipx" data-action="genre-remove" data-genre="' + esc(g) + '" aria-label="Remove ' + esc(g) + '">&#215;</button></span>';
  });
  wrap.innerHTML = html;
  var hint = $("genreFieldHint");
  if (hint) hint.hidden = picked.length > 0;
  var field = $("genreField");
  if (field) field.setAttribute("aria-expanded", genrePanelOpen ? "true" : "false");
}

function renderGenrePanel() {
  var panel = $("genrePanel");
  if (!panel) return;
  var scroll = panel.scrollTop;
  var picked = editGenres || [];
  var full = picked.length >= 5;
  var html = "";
  html += '<div class="genrenote">' + (full ? "Up to 5 genres." : picked.length + " of 5 picked.") + "</div>";
  GENRES.forEach(function (parent) {
    var subs = SUBGENRES_BY_PARENT[parent] || [];
    var isPicked = picked.indexOf(parent) !== -1;
    var expanded = !!genreExpanded[parent];
    html += '<div class="genrerow' + (isPicked ? " picked" : "") + (full && !isPicked ? " disabled" : "") + '">';
    html += '<button type="button" class="genrename" data-action="genre-pick" data-genre="' + esc(parent) + '"' + ((isPicked || full) ? " disabled" : "") + ">" + esc(parent) + (isPicked ? ' <span class="genrecheck" aria-label="picked">&#10003;</span>' : "") + "</button>";
    if (subs.length) html += '<button type="button" class="genreexp" data-action="genre-expand" data-genre="' + esc(parent) + '" aria-expanded="' + (expanded ? "true" : "false") + '" aria-label="' + (expanded ? "Hide" : "Show") + " subgenres of " + esc(parent) + '">' + (expanded ? "&#9650;" : "&#9660;") + "</button>";
    html += "</div>";
    if (expanded) {
      subs.forEach(function (sub) {
        var subPicked = picked.indexOf(sub) !== -1;
        html += '<div class="genrerow gensub' + (subPicked ? " picked" : "") + (full && !subPicked ? " disabled" : "") + '">';
        html += '<button type="button" class="genrename" data-action="genre-pick" data-genre="' + esc(sub) + '"' + ((subPicked || full) ? " disabled" : "") + ">" + esc(sub) + (subPicked ? ' <span class="genrecheck" aria-label="picked">&#10003;</span>' : "") + "</button>";
        html += "</div>";
      });
    }
  });
  html += '<div class="genrepanelfoot"><button type="button" class="btn small" data-action="genre-done">Done</button></div>';
  panel.innerHTML = html;
  panel.scrollTop = scroll;
}

function setGenrePanelRaw(open) {
  var panel = $("genrePanel");
  var field = $("genreField");
  genrePanelOpen = open;
  if (!panel || !field) return;
  panel.hidden = !open;
  field.setAttribute("aria-expanded", open ? "true" : "false");
  renderGenreChips();
}

// Opening the picker is a back step of its own; closing it by hand
// retires that step. Rebuilding the form calls the raw version, so
// a re-render never pushes or retires an entry.
function setGenrePanel(open) {
  if (!!genrePanelOpen === !!open) { setGenrePanelRaw(open); return; }
  setGenrePanelRaw(open);
  if (open) navPush("genre");
  else navClose("genre");
}

function pickGenre(name) {
  if (editGenres === null) editGenres = [];
  if (editGenres.length >= 5) return;
  if (editGenres.indexOf(name) !== -1) return;
  if (!GENRE_NAMES[normGenre(name)]) return;
  editGenres.push(name);
  renderGenreChips();
  renderGenrePanel();
}

function removeGenre(name) {
  if (editGenres === null) return;
  var i = editGenres.indexOf(name);
  if (i !== -1) editGenres.splice(i, 1);
  renderGenreChips();
  renderGenrePanel();
}

// Cover paste: the paste box under the cover photo in the edit form
// is a genuinely editable box, so browsers offer Paste in the
// right-click menu and Ctrl+V reaches it. The old box was a plain
// div with the file input nested inside it, so right-click never
// offered Paste and a click usually focused the file input instead.
// A pasted image is put into the file input through a DataTransfer,
// so saveDetails picks it up exactly like a chosen file. A small
// preview shows what was pasted, since a pasted image has no
// filename for the file input to show.

// Hint text inside the cover paste box. Also restored on blur if the
// box is emptied.
var COVER_PASTE_HINT = "Click here, then paste an image (Ctrl+V, or right-click and Paste).";
function showCoverPreview(file, label) {
  var box = $("coverPreview");
  var img = $("coverPreviewImg");
  var text = $("coverPreviewText");
  if (!box || !img) return;
  if (coverPreviewUrl) URL.revokeObjectURL(coverPreviewUrl);
  coverPreviewUrl = URL.createObjectURL(file);
  img.src = coverPreviewUrl;
  if (text) text.textContent = label;
  box.hidden = false;
}

function clearCoverPreview() {
  var box = $("coverPreview");
  if (coverPreviewUrl) {
    URL.revokeObjectURL(coverPreviewUrl);
    coverPreviewUrl = null;
  }
  if (box) box.hidden = true;
}

function handleCoverPaste(ev) {
  var items = ev.clipboardData && ev.clipboardData.items;
  if (!items) return;
  // Never let the browser insert anything into the paste box: it is
  // a target, not a text field.
  ev.preventDefault();
  var file = null;
  for (var i = 0; i < items.length; i++) {
    var item = items[i];
    if (item.type && item.type.indexOf("image/") === 0) {
      var f = item.getAsFile();
      if (f) { file = f; break; }
    }
  }
  if (!file) {
    showNotice("No image on the clipboard, copy an image first.", true);
    return;
  }
  var coverEl = $("editCover");
  if (!coverEl) return;
  var dt = new DataTransfer();
  dt.items.add(file);
  coverEl.files = dt.files;
  showCoverPreview(file, "Pasted image");
}

function handleCoverFileChange() {
  var coverEl = $("editCover");
  var file = coverEl && coverEl.files && coverEl.files[0] ? coverEl.files[0] : null;
  if (file) showCoverPreview(file, file.name);
  else clearCoverPreview();
}

function saveDetails(book) {
  var titleEl = $("editTitle");
  var authorEl = $("editAuthor");
  var seriesEl = $("editSeries");
  var seriesPosEl = $("editSeriesPosition");
  var descEl = $("editDescription");
  var releaseEl = $("editRelease");
  var yearEl = $("editYear");
  var pagesEl = $("editPages");
  var publisherEl = $("editPublisher");
  var isbnEl = $("editIsbn");
  var languageEl = $("editLanguage");
  var coverEl = $("editCover");
  if (!titleEl || !authorEl) return;
  if (editGenres === null) editGenres = validPickedGenres(book.genres);
  var details = {
    id: book.id,
    title: titleEl.value,
    author: authorEl.value,
    series_name: seriesEl ? seriesEl.value : "",
    series_position: seriesPosEl ? seriesPosEl.value : "",
    description: descEl ? descEl.value : "",
    published_date: releaseEl ? releaseEl.value : "",
    year: yearEl ? yearEl.value : "",
    page_count: pagesEl ? pagesEl.value : "",
    publisher: publisherEl ? publisherEl.value : "",
    isbn: isbnEl ? isbnEl.value : "",
    language: languageEl ? languageEl.value : "",
    genres: editGenres.join(", ")
  };
  var coverFile = coverEl && coverEl.files && coverEl.files[0] ? coverEl.files[0] : null;
  var chain = Promise.resolve();
  if (coverFile) {
    var form = new FormData();
    form.append("id", String(book.id));
    form.append("cover", coverFile);
    chain = chain.then(function () {
      return fetch("/api/set-cover", { method: "POST", body: form }).then(function (resp) {
        if (resp.status === 403) {
          window.location.reload();
          return Promise.reject(new Error("Please enter the passcode first."));
        }
        return resp.json().catch(function () { return {}; }).then(function (data) {
          if (!resp.ok || !data.ok) throw new Error(data.error || "Something went wrong. Try again.");
          return data;
        });
      });
    });
  }
  chain.then(function () {
    return postJson("/api/set-details", details);
  }).then(function (data) {
    var wasEditing = detailEditing && state.detailId === book.id;
    detailEditing = false;
    editGenres = null;
    genreExpanded = {};
    genrePanelOpen = false;
    return refreshData().then(function () { if (wasEditing) navClose("edit"); return data; });
  }).then(function (data) {
    var msg = "Saved.";
    if (data && data.new_filename) msg += " The Dropbox file will be renamed to " + data.new_filename + ".";
    // Only mention the lock when this save locked the book; a book
    // that was already locked says nothing new about it.
    if (data && data.locked && !book.locked) msg += " Automatic updates are off for this book now.";
    showNotice(msg);
  }).catch(function (err) {
    showNotice(err.message, true);
  });
}

function refreshBook(book, btn) {
  if (btn) { btn.disabled = true; btn.textContent = "Refreshing..."; }
  postJson("/api/refresh-book", { id: book.id }).then(function (data) {
    return refreshData().then(function () { return data; });
  }).then(function (data) {
    if (!data.matched) { showNotice("No match found for this book."); return; }
    if (!data.changed || !data.changed.length) { showNotice("Already up to date."); return; }
    showNotice("Refreshed: " + data.changed.join(", ") + ".");
  }).catch(function (err) {
    showNotice(err.message, true);
  });
}

function setLocked(book, locked) {
  postJson("/api/set-locked", { id: book.id, locked: locked }).then(function () {
    return refreshData();
  }).then(function () {
    showNotice(locked ? "Automatic updates are off for this book." : "Automatic updates are back on for this book.");
  }).catch(function (err) {
    showNotice(err.message, true);
  });
}

function saveRating(book, rating) {
  postJson("/api/set-rating", { id: book.id, rating: rating }).then(function () {
    return refreshData();
  }).then(function () {
    showNotice(rating === null ? "Rating cleared." : "Rating saved.");
  }).catch(function (err) { showNotice(err.message, true); });
}

function saveRead(book, read) {
  postJson("/api/set-read", { id: book.id, read: read }).then(function () {
    return refreshData();
  }).then(function () {
    showNotice(read ? "Marked as read." : "Read mark removed.");
  }).catch(function (err) { showNotice(err.message, true); });
}

function saveReader(book, reader) {
  postJson("/api/set-reader", { id: book.id, reader: reader }).then(function () {
    return refreshData();
  }).then(function () {
    showNotice("Reader saved.");
  }).catch(function (err) {
    showNotice(err.message, true);
    renderDetail();
  });
}

function addDetailToList(book) {
  var sel = $("detailListSel");
  if (!sel) return;
  var list = listById(Number(sel.value));
  if (!list) return;
  postJson("/api/lists/add", { list_id: list.id, book_id: book.id })
    .then(function (data) { return refreshData().then(function () { return data; }); })
    .then(function (data) { showNotice(data && data.already ? "That book is already in " + list.name + "." : "Book added to " + list.name + "."); })
    .catch(function (err) { showNotice(err.message, true); });
}

// Deleting a book: the confirm overlay asks first, then the book
// leaves the shelves at once and its Dropbox file is queued for the
// nightly move to review for deletion. Closing returns to the
// shelves, never to a stale series view.
var deleteBookId = null;

function openDeleteBookRaw(book) {
  deleteBookId = book.id;
  $("deleteTitle").textContent = book.title;
  $("deleteOverlay").hidden = false;
}

function openDeleteBook(book) {
  openDeleteBookRaw(book);
  navPush("delete");
}

function closeDeleteBookRaw() {
  deleteBookId = null;
  $("deleteOverlay").hidden = true;
}

function closeDeleteBook() {
  closeDeleteBookRaw();
  navClose("delete");
}

function confirmDeleteBook() {
  var id = deleteBookId;
  if (!id) return;
  postJson("/api/delete-book", { id: id }).then(function () {
    state.books = state.books.filter(function (b) { return b.id !== id; });
    state.lists.forEach(function (l) {
      l.items = l.items.filter(function (bookId) { return bookId !== id; });
    });
    closeDeleteBookRaw();
    closeSeriesRaw();
    closeDetailRaw();
    navClose("delete");
    navClose("series");
    navClose("detail");
    render();
    showNotice("Book deleted. The file moves to review for deletion at the next nightly check.");
  }).catch(function (err) {
    closeDeleteBook();
    showNotice(err.message, true);
  });
}

// ---- Lists view ----

function openLists() {
  if (!$("filtersPanel").hidden) { setFiltersOpenRaw(false); navClose("filters"); }
  listView.selectedId = null;
  listView.edit = false;
  listView.picker = false;
  listView.renaming = false;
  listView.confirmingDelete = false;
  renderLists();
  $("listsOverlay").hidden = false;
  navPush("lists");
}

function closeLists() {
  $("listsOverlay").hidden = true;
  navClose("lists");
  updateTopBtn();
}

function renderLists() {
  var list = listView.selectedId !== null ? listById(listView.selectedId) : null;
  if (listView.selectedId !== null && !list) {
    listView.selectedId = null;
    listView.edit = false;
    listView.picker = false;
    list = null;
  }
  var html = "";
  html += '<button type="button" class="btn" data-action="close-lists">Close</button>';
  if (!list) {
    html += "<h2>Lists</h2>";
    html += '<div class="createrow"><input type="text" id="newListName" placeholder="New list name" maxlength="60" aria-label="New list name"><button type="button" class="btn primary" data-action="create-list">Create list</button></div>';
    if (!state.lists.length) html += '<p class="muted">No lists yet. Create one to group books your own way.</p>';
    state.lists.forEach(function (l) {
      html += '<button type="button" class="listrow" data-action="open-list" data-list-id="' + l.id + '"><span>' + esc(l.name) + '</span><span class="muted">' + l.items.length + (l.items.length === 1 ? " book" : " books") + "</span></button>";
    });
  } else {
    html += '<button type="button" class="btn small" data-action="back-lists">All lists</button>';
    if (listView.renaming) {
      html += '<div class="createrow"><input type="text" id="renameInput" value="' + esc(list.name) + '" maxlength="60" aria-label="List name"><button type="button" class="btn primary" data-action="save-rename">Save</button><button type="button" class="btn" data-action="cancel-rename">Cancel</button></div>';
    } else {
      html += "<h2>" + esc(list.name) + "</h2>";
      html += '<div class="listbtns"><button type="button" class="btn small" data-action="start-rename">Rename</button>';
      if (listView.confirmingDelete) {
        html += '<span class="muted">Delete this list? The books stay on your shelves.</span><button type="button" class="btn small" data-action="confirm-delete">Delete</button><button type="button" class="btn" data-action="cancel-delete">Cancel</button>';
      } else {
        html += '<button type="button" class="btn small" data-action="start-delete">Delete list</button>';
      }
      html += "</div>";
    }
    html += '<div class="listbtns"><button type="button" class="btn small" data-action="toggle-edit">' + (listView.edit ? "Done" : "Edit") + '</button><button type="button" class="btn small" data-action="toggle-picker">' + (listView.picker ? "Hide picker" : "Add books") + "</button></div>";
    if (listView.edit) {
      html += '<div class="listbtns"><button type="button" class="btn small primary" data-action="save-order">Save order</button><span class="muted">Type a position number for each book, then tap Save order.</span></div>';
    }
    if (listView.picker) {
      html += '<div class="picker"><input type="search" id="pickerSearch" placeholder="Search title or author" value="' + esc(listView.pickerQuery) + '" aria-label="Search books to add"><div id="pickerResults"></div></div>';
    }
    if (!list.items.length) html += '<p class="muted">No books in this list yet.</p>';
    list.items.forEach(function (bookId, idx) {
      var book = bookById(bookId);
      if (!book) return;
      var cover = safeCover(book.cover_url);
      html += '<div class="listbook">';
      if (cover) html += '<img class="listthumb" src="' + esc(cover) + '" alt="" loading="lazy">';
      else html += '<span class="listthumb empty" aria-hidden="true"></span>';
      html += '<button type="button" class="listbooktitle" data-action="open-book" data-book-id="' + book.id + '">' + esc(book.title) + "</button>";
      if (listView.edit) {
        html += '<input type="number" class="listpos" inputmode="numeric" min="1" value="' + (idx + 1) + '" data-book-id="' + book.id + '" aria-label="Position of ' + esc(book.title) + '">';
        html += '<button type="button" class="btn small" data-action="move-up" data-book-id="' + book.id + '"' + (idx === 0 ? " disabled" : "") + ">Up</button>";
        html += '<button type="button" class="btn small" data-action="move-down" data-book-id="' + book.id + '"' + (idx === list.items.length - 1 ? " disabled" : "") + ">Down</button>";
        html += '<button type="button" class="btn small" data-action="remove-from-list" data-book-id="' + book.id + '">Remove</button>';
      }
      html += "</div>";
    });
  }
  $("listsBody").innerHTML = html;
  if (list && listView.picker) renderPickerResults();
}

function renderPickerResults() {
  var list = listById(listView.selectedId);
  var box = $("pickerResults");
  if (!list || !box) return;
  var q = listView.pickerQuery.trim().toLowerCase();
  var inList = {};
  list.items.forEach(function (id) { inList[id] = true; });
  var matches = state.books.filter(function (book) {
    if (inList[book.id]) return false;
    if (!q) return true;
    var hay = (String(book.title || "") + " " + String(book.author || "")).toLowerCase();
    return hay.indexOf(q) !== -1;
  });
  var sorted = sortBooks(matches);
  var shown = sorted.slice(0, 50);
  var html = "";
  shown.forEach(function (book) {
    html += '<div class="pickerrow"><span class="pickertitle">' + esc(book.title) + '</span><span class="muted">' + esc(book.author || "") + '</span><button type="button" class="btn small" data-action="picker-add" data-book-id="' + book.id + '">Add</button></div>';
  });
  if (!shown.length) html += '<p class="muted">No matching books to add.</p>';
  if (sorted.length > 50) html += '<p class="muted">Showing 50 of ' + sorted.length + ' matches. Narrow your search to see more.</p>';
  box.innerHTML = html;
}

function createList() {
  var input = $("newListName");
  var name = input ? input.value.trim() : "";
  if (!name) { showNotice("Give the list a name first.", true); return; }
  postJson("/api/lists/create", { name: name }).then(function () {
    return refreshData();
  }).then(function () { showNotice("List created."); })
  .catch(function (err) { showNotice(err.message, true); });
}

function saveRename(list) {
  var input = $("renameInput");
  var name = input ? input.value.trim() : "";
  if (!name) { showNotice("Give the list a name first.", true); return; }
  postJson("/api/lists/rename", { id: list.id, name: name }).then(function () {
    var wasRenaming = listView.renaming && !$("listsOverlay").hidden;
    listView.renaming = false;
    return refreshData().then(function () { if (wasRenaming) navClose("listRename"); });
  }).then(function () { showNotice("List renamed."); })
  .catch(function (err) { showNotice(err.message, true); });
}

function deleteList(list) {
  postJson("/api/lists/delete", { id: list.id }).then(function () {
    var wasOpen = listView.selectedId === list.id && !$("listsOverlay").hidden;
    listView.selectedId = null;
    listView.edit = false;
    listView.picker = false;
    listView.renaming = false;
    listView.confirmingDelete = false;
    return refreshData().then(function () { if (wasOpen) navClose("list"); });
  }).then(function () { showNotice("List deleted."); })
  .catch(function (err) { showNotice(err.message, true); });
}

function moveInList(list, bookId, direction) {
  postJson("/api/lists/move", { list_id: list.id, book_id: bookId, direction: direction })
    .then(function () { return refreshData(); })
    .catch(function (err) { showNotice(err.message, true); });
}

// Reorder a list by the position numbers typed in Edit mode.
// Books with a blank or invalid number keep their old position:
// they stay put, and the numbered books fill the remaining slots
// in number order, stable for ties in the current order. Returns
// the new order and how many books kept their old place.
function orderBooksByNumbers(ids, values) {
  var entries = ids.map(function (id, i) {
    var raw = String(values[i] === null || values[i] === undefined ? "" : values[i]).trim();
    var n = raw === "" ? null : Number(raw);
    if (n === null || !Number.isFinite(n) || Math.floor(n) !== n || n < 1) return { id: id, old: i, num: null };
    return { id: id, old: i, num: n };
  });
  var keptOld = entries.filter(function (e) { return e.num === null; }).length;
  var numbered = entries.filter(function (e) { return e.num !== null; }).sort(function (a, b) {
    return (a.num - b.num) || (a.old - b.old);
  });
  var out = new Array(ids.length);
  entries.forEach(function (e) { if (e.num === null) out[e.old] = e.id; });
  var j = 0;
  numbered.forEach(function (e) {
    while (out[j] !== undefined) j++;
    out[j] = e.id;
    j++;
  });
  return { order: out, keptOld: keptOld };
}

function saveListOrder(list) {
  var inputs = document.querySelectorAll("#listsBody .listpos");
  var ids = [];
  var values = [];
  inputs.forEach(function (inp) {
    ids.push(Number(inp.getAttribute("data-book-id")));
    values.push(inp.value);
  });
  if (!ids.length) return;
  var result = orderBooksByNumbers(ids, values);
  postJson("/api/lists/reorder", { list_id: list.id, order: result.order })
    .then(function () { return refreshData(); })
    .then(function () {
      showNotice(result.keptOld
        ? "Some numbers were blank or invalid, so those books kept their place. Order saved."
        : "List order saved.");
    })
    .catch(function (err) { showNotice(err.message, true); });
}

function removeFromList(list, bookId) {
  postJson("/api/lists/remove", { list_id: list.id, book_id: bookId })
    .then(function () { return refreshData(); })
    .then(function () { showNotice("Book removed from the list."); })
    .catch(function (err) { showNotice(err.message, true); });
}

function addToList(list, bookId) {
  postJson("/api/lists/add", { list_id: list.id, book_id: bookId })
    .then(function (data) { return refreshData().then(function () { return data; }); })
    .then(function (data) { showNotice(data && data.already ? "That book is already in the list." : "Book added to the list."); })
    .catch(function (err) { showNotice(err.message, true); });
}

// ---- Series view ----
// Books in a series, in book-number order only. Books with no
// position go last, ordered by release date (published date, or
// the year when no full date is known), then title.
var seriesName = null;

function formatSeriesPosition(p) {
  if (p === null || p === undefined || p === "") return "";
  var n = Number(p);
  if (!Number.isFinite(n)) return "";
  return "Book " + (n % 1 === 0 ? String(Math.round(n)) : String(n));
}

function seriesReleaseYear(book) {
  if (book.year) return Number(book.year) || 0;
  var m = String(book.published_date || "").match(/(\d{4})/);
  return m ? Number(m[1]) : 0;
}

function seriesBooks(name) {
  var list = state.books.filter(function (b) { return (b.series_name || "") === name; });
  list.sort(function (a, b) {
    var pa = a.series_position, pb = b.series_position;
    var ha = pa !== null && pa !== undefined && pa !== "";
    var hb = pb !== null && pb !== undefined && pb !== "";
    if (ha && hb) {
      var d = Number(pa) - Number(pb);
      if (d) return d;
      return sortTitleOf(a).localeCompare(sortTitleOf(b));
    }
    if (ha) return -1;
    if (hb) return 1;
    var ya = seriesReleaseYear(a), yb = seriesReleaseYear(b);
    if (ya !== yb) return ya - yb;
    var da = String(a.published_date || ""), db = String(b.published_date || "");
    if (da !== db) return da < db ? -1 : 1;
    return sortTitleOf(a).localeCompare(sortTitleOf(b));
  });
  return list;
}

function openSeries(name) {
  seriesName = name;
  renderSeries();
  $("seriesOverlay").hidden = false;
  navPush("series");
}

function closeSeriesRaw() {
  seriesName = null;
  $("seriesOverlay").hidden = true;
}

function closeSeries() {
  closeSeriesRaw();
  navClose("series");
}

function renderSeries() {
  var books = seriesName ? seriesBooks(seriesName) : [];
  var html = "";
  html += '<button type="button" class="btn" data-action="close-series">Close</button>';
  html += "<h2>" + esc(seriesName || "") + "</h2>";
  html += '<p class="muted">' + books.length + (books.length === 1 ? " book" : " books") + " in book-number order.</p>";
  if (!books.length) html += '<p class="muted">No books in this series.</p>';
  books.forEach(function (book) {
    var cover = safeCover(book.cover_url);
    html += '<div class="listbook">';
    if (cover) html += '<img class="listthumb" src="' + esc(cover) + '" alt="" loading="lazy">';
    else html += '<span class="listthumb empty" aria-hidden="true"></span>';
    html += '<div class="seriesinfo">';
    html += '<button type="button" class="listbooktitle" data-action="open-series-book" data-book-id="' + book.id + '">' + esc(book.title) + "</button>";
    var meta = [];
    var pos = formatSeriesPosition(book.series_position);
    if (pos) meta.push(pos);
    if (book.author) meta.push(book.author);
    var rel = String(book.published_date || "").trim() || (book.year ? String(book.year) : "");
    if (rel) meta.push(rel);
    html += '<span class="seriesmeta">' + esc(meta.join(" \u00b7 ")) + "</span>";
    html += "</div>";
    html += "</div>";
  });
  $("seriesBody").innerHTML = html;
}

// ---- Wiring ----

function setFiltersOpenRaw(open) {
  $("filtersPanel").hidden = !open;
  $("filtersBtn").setAttribute("aria-expanded", open ? "true" : "false");
}

function setFiltersOpen(open) {
  var wasOpen = !$("filtersPanel").hidden;
  setFiltersOpenRaw(open);
  if (open && !wasOpen) navPush("filters");
  else if (!open && wasOpen) navClose("filters");
}
$("filtersBtn").addEventListener("click", function (e) {
  e.stopPropagation();
  setFiltersOpen($("filtersPanel").hidden);
});
$("filtersClose").addEventListener("click", function () { setFiltersOpen(false); });
document.addEventListener("click", function (e) {
  var panel = $("filtersPanel");
  if (!panel || panel.hidden) return;
  if (panel.contains(e.target) || e.target === $("filtersBtn")) return;
  setFiltersOpen(false);
});

// Tapping outside the genre picker closes its panel. Clicks the
// detail handler already dealt with (a pick, an expand, a remove,
// Done) never reach here: they stop propagation there. A tap on the
// field itself is guarded below, so opening the panel does not close
// it again in the same tap.
document.addEventListener("click", function (e) {
  var panel = $("genrePanel");
  if (!panel || panel.hidden) return;
  if (panel.contains(e.target)) return;
  if (e.target.closest && e.target.closest("#genreField")) return;
  setGenrePanel(false);
});

$("jumpto").addEventListener("click", function (e) {
  var t = e.target.closest("[data-jump]");
  if (!t || t.disabled) return;
  var letter = t.getAttribute("data-jump");
  var heads = document.querySelectorAll(".shelfhead, .plaque");
  for (var i = 0; i < heads.length; i++) {
    var head = heads[i];
    var match = false;
    if (head.classList.contains("plaque")) {
      var lo = head.getAttribute("data-lo") || "";
      var hi = head.getAttribute("data-hi") || "";
      if (letter === "#") match = lo < "A" || lo > "Z";
      else match = lo <= letter && letter <= hi;
    } else {
      var first = head.textContent.trim().charAt(0).toUpperCase();
      match = letter === "#" ? (first < "A" || first > "Z") : (first === letter);
    }
    if (match) {
      if (head.scrollIntoView) head.scrollIntoView();
      return;
    }
  }
});

// The Back to top button watches the page scroll, and the Lists
// overlay scroll when a list is open: the overlay is its own
// scrolling box, so the page itself does not move while it is up.
// Tapping the button scrolls whichever one is showing back to
// the top.
function updateTopBtn() {
  var ov = $("listsOverlay");
  var y = 0;
  if (ov && !ov.hidden) y = ov.scrollTop || 0;
  else y = window.scrollY || document.documentElement.scrollTop || 0;
  $("topBtn").hidden = y <= 400;
}
window.addEventListener("scroll", updateTopBtn);
$("listsOverlay").addEventListener("scroll", updateTopBtn);
$("topBtn").addEventListener("click", function () {
  var ov = $("listsOverlay");
  if (ov && !ov.hidden) {
    if (ov.scrollTo) ov.scrollTo({ top: 0, behavior: "smooth" });
    else ov.scrollTop = 0;
    return;
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
});

$("search").addEventListener("input", function (e) { state.search = e.target.value; render(); });
$("sortSel").addEventListener("change", function (e) { state.sort = e.target.value; render(); });
$("dirBtn").addEventListener("click", function () {
  state.dir = state.dir === "asc" ? "desc" : "asc";
  $("dirBtn").textContent = state.dir === "asc" ? "Ascending" : "Descending";
  render();
});
document.querySelectorAll(".chip").forEach(function (chip) {
  chip.addEventListener("click", function () {
    state.reader = chip.getAttribute("data-reader");
    document.querySelectorAll(".chip").forEach(function (c) { c.classList.toggle("active", c === chip); });
    render();
  });
});
$("genreSel").addEventListener("change", function (e) { state.genre = e.target.value; render(); });
$("readSel").addEventListener("change", function (e) { state.readFilter = e.target.value; render(); });

function setView(view) {
  if (view === state.view) { render(); return; }
  state.view = view;
  $("coverView").classList.toggle("active", view === "cover");
  $("spineView").classList.toggle("active", view === "spine");
  if (flipBookId !== null) { closeFlipRaw(false); navClose("flip"); }
  render();
  navPush("view");
}
$("coverView").addEventListener("click", function () { setView("cover"); });
$("spineView").addEventListener("click", function () { setView("spine"); });

var resizeTimer = null;
window.addEventListener("resize", function () {
  if (resizeTimer) clearTimeout(resizeTimer);
  resizeTimer = setTimeout(function () {
    if (state.view === "spine") render();
    if (state.detailId !== null && !$("detailOverlay").hidden) layoutDetail();
  }, 150);
});

// The flip: tapping a spine slides the book out of the shelf and
// turns it around to show the cover. The card starts on its spine
// side, small and low, and turns to the cover side as it settles.
function openFlipRaw(id) {
  var book = bookById(id);
  if (!book) return;
  flipBookId = id;
  var cover = safeCover(book.cover_url);
  var html = "";
  html += '<button type="button" class="flipface flipfront" data-flip-cover data-book-id="' + book.id + '" aria-label="' + esc(book.title) + " by " + esc(book.author || "") + '">';
  if (cover) {
    html += '<img src="' + esc(cover) + '" alt="">';
  } else {
    html += '<span class="nocover"><span class="nctitle">' + esc(book.title) + '</span><span class="ncauthor">' + esc(book.author || "") + "</span></span>";
  }
  if (book.is_read) html += '<span class="covercheck" aria-label="Read">&#10003;</span>';
  html += "</button>";
  html += '<div class="flipface flipback spinepat-' + spineDesign(book) + '" style="background-color:' + spineColor(book) + '">';
  html += '<span class="spinetext"><span class="spinetitle">' + esc(book.title) + '</span><span class="spineauthor">' + esc(book.author || "") + "</span></span>";
  html += "</div>";
  $("flipCard").innerHTML = html;
  $("flipCard").classList.remove("open");
  $("flipOverlay").hidden = false;
  setTimeout(function () { $("flipCard").classList.add("open"); }, 30);
}

function openFlip(id) {
  if (!$("filtersPanel").hidden) { setFiltersOpenRaw(false); navClose("filters"); }
  openFlipRaw(id);
  if (flipBookId !== null) navPush("flip");
}

function closeFlipRaw(animate) {
  flipBookId = null;
  if ($("flipOverlay").hidden) return;
  if (animate) {
    $("flipCard").classList.remove("open");
    setTimeout(function () { $("flipOverlay").hidden = true; }, 600);
  } else {
    $("flipOverlay").hidden = true;
  }
}

function closeFlip(animate) {
  closeFlipRaw(animate);
  navClose("flip");
}

$("flipOverlay").addEventListener("click", function (e) {
  var coverBtn = e.target.closest("[data-flip-cover]");
  if (coverBtn) {
    var id = Number(coverBtn.getAttribute("data-book-id"));
    // The flipped cover is gone for good once its details open:
    // back from the details goes to the shelves, like Close does.
    closeFlipRaw(false);
    navClose("flip");
    openDetail(id);
    return;
  }
  if (!e.target.closest(".flipcard")) closeFlip(true);
});

$("shelves").addEventListener("click", function (e) {
  var t = e.target.closest("[data-book-id]");
  if (!t) return;
  var id = Number(t.getAttribute("data-book-id"));
  if (state.view === "spine") openFlip(id);
  else openDetail(id);
});

$("detailBody").addEventListener("click", function (e) {
  var t = e.target.closest("[data-action]");
  if (!t) {
    // Tapping the genre field opens or closes its panel. Anything
    // with a data-action inside the field (a chip's remove button)
    // is handled above instead, so it never toggles the panel.
    if (e.target.closest("#genreField") && detailEditing) setGenrePanel(!genrePanelOpen);
    return;
  }
  var action = t.getAttribute("data-action");
  var book = bookById(state.detailId);
  if (!book) return;
  if (action === "close-detail") closeDetail();
  else if (action === "refresh-book") refreshBook(book, t);
  else if (action === "open-series") openSeries(book.series_name);
  else if (action === "start-delete-book") openDeleteBook(book);
  else if (action === "set-rating") {
    var v = parseFloat(t.getAttribute("data-rating"));
    if (v === 0.5 && book.rating === 0.5) saveRating(book, null);
    else saveRating(book, v);
  }
  else if (action === "toggle-read") saveRead(book, !book.is_read);
  else if (action === "add-to-list") addDetailToList(book);
  else if (action === "edit-title-author") {
    detailEditing = true;
    editGenres = validPickedGenres(book.genres);
    genreExpanded = {};
    genrePanelOpen = false;
    renderDetail();
    navPush("edit");
    var inp = $("editTitle");
    if (inp) { inp.focus(); inp.select(); }
  }
  else if (action === "save-details") saveDetails(book);
  else if (action === "set-locked-off") setLocked(book, false);
  else if (action === "cancel-title-author") { detailEditing = false; editGenres = null; genreExpanded = {}; genrePanelOpen = false; renderDetail(); navClose("edit"); }
  else if (action === "genre-pick") { e.stopPropagation(); pickGenre(t.getAttribute("data-genre")); }
  else if (action === "genre-expand") { e.stopPropagation(); var p = t.getAttribute("data-genre"); genreExpanded[p] = !genreExpanded[p]; renderGenrePanel(); }
  else if (action === "genre-remove") { e.stopPropagation(); removeGenre(t.getAttribute("data-genre")); }
  else if (action === "genre-done") { e.stopPropagation(); setGenrePanel(false); }
});

$("detailBody").addEventListener("keydown", function (e) {
  // Escape closes the genre panel first, not the dialog: stopping
  // the event here keeps the document handler from closing the
  // details while the panel is open.
  if (e.key === "Escape" && genrePanelOpen) {
    e.preventDefault();
    e.stopPropagation();
    setGenrePanel(false);
    return;
  }
  if ((e.key === "Enter" || e.key === " ") && e.target.id === "genreField") {
    e.preventDefault();
    setGenrePanel(!genrePanelOpen);
    return;
  }
  if (e.key === "Enter" && (e.target.id === "editTitle" || e.target.id === "editAuthor" || e.target.id === "editRelease" || e.target.id === "editYear" || e.target.id === "editPages" || e.target.id === "editPublisher" || e.target.id === "editIsbn" || e.target.id === "editLanguage")) {
    e.preventDefault();
    var book = bookById(state.detailId);
    if (book) saveDetails(book);
  }
});

$("detailBody").addEventListener("change", function (e) {
  if (e.target.id === "detailReader") {
    var book = bookById(state.detailId);
    if (book) saveReader(book, e.target.value);
  }
});

$("listsBtn").addEventListener("click", openLists);

// About search and collapse: every section starts collapsed, and
// tapping its heading opens or closes it. Searching shows only
// the sections whose heading or text matches, opened so the match
// is visible, with a plain note when nothing matches. Clearing
// the search shows every section, collapsed again.
function filterAbout(q) {
  var query = String(q || "").trim().toLowerCase();
  var any = false;
  document.querySelectorAll("#aboutOverlay .aboutsec").forEach(function (sec) {
    var show = !query || sec.textContent.toLowerCase().indexOf(query) !== -1;
    sec.hidden = !show;
    if (show) {
      any = true;
      sec.classList.toggle("collapsed", !query);
    }
  });
  var note = $("aboutNoMatch");
  if (note) note.hidden = !(query && !any);
}
$("aboutSearch").addEventListener("input", function (e) { filterAbout(e.target.value); });
$("aboutOverlay").addEventListener("click", function (e) {
  var h = e.target.closest ? e.target.closest(".abouthead") : null;
  if (!h) return;
  var sec = h.parentElement;
  if (sec) sec.classList.toggle("collapsed");
});
function closeAbout() {
  $("aboutOverlay").hidden = true;
  navClose("about");
}
$("aboutBtn").addEventListener("click", function () {
  if (!$("filtersPanel").hidden) { setFiltersOpenRaw(false); navClose("filters"); }
  var s = $("aboutSearch");
  if (s) s.value = "";
  filterAbout("");
  $("aboutOverlay").hidden = false;
  navPush("about");
});
$("aboutClose").addEventListener("click", closeAbout);

$("listsBody").addEventListener("click", function (e) {
  var t = e.target.closest("[data-action]");
  if (!t) return;
  var action = t.getAttribute("data-action");
  if (action === "close-lists") { closeLists(); return; }
  if (action === "back-lists") {
    listView.selectedId = null; listView.edit = false; listView.picker = false;
    listView.renaming = false; listView.confirmingDelete = false; renderLists();
    navClose("list"); return;
  }
  if (action === "create-list") { createList(); return; }
  if (action === "open-list") {
    listView.selectedId = Number(t.getAttribute("data-list-id"));
    listView.edit = false; listView.picker = false;
    listView.renaming = false; listView.confirmingDelete = false;
    renderLists();
    navPush("list"); return;
  }
  if (action === "open-book") { openDetail(Number(t.getAttribute("data-book-id"))); return; }
  var list = listById(listView.selectedId);
  if (!list) return;
  if (action === "toggle-edit") {
    listView.edit = !listView.edit; renderLists();
    if (listView.edit) navPush("listEdit"); else navClose("listEdit");
  }
  else if (action === "toggle-picker") {
    listView.picker = !listView.picker; renderLists();
    if (listView.picker) { navPush("listPicker"); var s = $("pickerSearch"); if (s) s.focus(); }
    else navClose("listPicker");
  }
  else if (action === "start-rename") {
    listView.renaming = true; renderLists();
    navPush("listRename");
    var inp = $("renameInput"); if (inp) { inp.focus(); inp.select(); }
  }
  else if (action === "cancel-rename") { listView.renaming = false; renderLists(); navClose("listRename"); }
  else if (action === "save-rename") { saveRename(list); }
  else if (action === "start-delete") { listView.confirmingDelete = true; renderLists(); navPush("listDeleteConfirm"); }
  else if (action === "cancel-delete") { listView.confirmingDelete = false; renderLists(); navClose("listDeleteConfirm"); }
  else if (action === "confirm-delete") { deleteList(list); }
  else if (action === "move-up") { moveInList(list, Number(t.getAttribute("data-book-id")), "up"); }
  else if (action === "move-down") { moveInList(list, Number(t.getAttribute("data-book-id")), "down"); }
  else if (action === "save-order") { saveListOrder(list); }
  else if (action === "remove-from-list") { removeFromList(list, Number(t.getAttribute("data-book-id"))); }
  else if (action === "picker-add") { addToList(list, Number(t.getAttribute("data-book-id"))); }
});

$("seriesBody").addEventListener("click", function (e) {
  var t = e.target.closest("[data-action]");
  if (!t) return;
  var action = t.getAttribute("data-action");
  if (action === "close-series") { closeSeries(); return; }
  // The series overlay sits above the details dialog, so hide it
  // first: opening the book then shows its details on top. Its
  // history entry stays live, so back returns to the series.
  if (action === "open-series-book") { var id = Number(t.getAttribute("data-book-id")); closeSeriesRaw(); openDetail(id); return; }
});

$("deleteBody").addEventListener("click", function (e) {
  var t = e.target.closest("[data-action]");
  if (!t) return;
  var action = t.getAttribute("data-action");
  if (action === "cancel-delete-book") closeDeleteBook();
  else if (action === "confirm-delete-book") confirmDeleteBook();
});

$("listsBody").addEventListener("input", function (e) {
  if (e.target.id === "pickerSearch") { listView.pickerQuery = e.target.value; renderPickerResults(); }
});

$("listsBody").addEventListener("keydown", function (e) {
  if (e.key === "Enter" && e.target.id === "newListName") { e.preventDefault(); createList(); }
  if (e.key === "Enter" && e.target.id === "renameInput") {
    e.preventDefault();
    var list = listById(listView.selectedId);
    if (list) saveRename(list);
  }
});

document.querySelectorAll(".backdrop").forEach(function (b) {
  b.addEventListener("click", function () {
    if (b.parentElement.id === "listsOverlay") closeLists();
    else if (b.parentElement.id === "aboutOverlay") closeAbout();
    else if (b.parentElement.id === "seriesOverlay") closeSeries();
    else if (b.parentElement.id === "deleteOverlay") closeDeleteBook();
  });
});

document.addEventListener("keydown", function (e) {
  if (e.key !== "Escape") return;
  if (!$("deleteOverlay").hidden) closeDeleteBook();
  else if (!$("seriesOverlay").hidden) closeSeries();
  else if (!$("detailOverlay").hidden) closeDetail();
  else if (!$("listsOverlay").hidden) closeLists();
  else if (!$("aboutOverlay").hidden) closeAbout();
  else if (!$("filtersPanel").hidden) setFiltersOpen(false);
  else if (!$("flipOverlay").hidden) closeFlip(true);
});

function loadList() {
  $("loading").hidden = false;
  $("loadError").hidden = true;
  fetch("/api/list").then(function (resp) {
    if (resp.status === 403) { window.location.reload(); return null; }
    if (!resp.ok) throw new Error("Could not load the books. Try again.");
    return resp.json();
  }).then(function (data) {
    if (!data) return;
    state.books = data.books || [];
    state.lists = data.lists || [];
    $("loading").hidden = true;
    render();
  }).catch(function () {
    $("loading").hidden = true;
    $("loadError").hidden = false;
  });
}

$("retryBtn").addEventListener("click", loadList);

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(function () {});
}

navInit();
loadList();
</script>
</body>
</html>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      // Passcode gate: once SITE_PASSCODE is set, everything except
      // the unlock endpoint and the installable-app files needs a
      // device token. A browser visit gets the code box; an API call
      // gets a 403 so the app can send the browser back to the box.
      const gateExempt =
        path === "/api/unlock" ||
        path === "/sw.js" ||
        path === "/manifest.json" ||
        path === "/icon.svg" ||
        path === "/favicon.ico";
      if (!gateExempt && !(await gateUnlocked(env, request))) {
        if (path === "/" && request.method === "GET") {
          return new Response(gateHtml(), {
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "Cache-Control": "no-store",
              "X-Robots-Tag": "noindex, nofollow",
            },
          });
        }
        return jsonResponse({ ok: false, error: "Please enter the passcode first." }, 403);
      }
      if (path === "/api/unlock" && request.method === "POST") {
        return await handleUnlock(env, request);
      }
      if (path === "/" && request.method === "GET") {
        return new Response(pageHtml(), {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Robots-Tag": "noindex, nofollow",
          },
        });
      }
      if (path === "/api/list" && request.method === "GET") {
        return await handleList(env);
      }
      if (path === "/api/set-read" && request.method === "POST") {
        return await handleSetRead(env, request);
      }
      if (path === "/api/set-rating" && request.method === "POST") {
        return await handleSetRating(env, request);
      }
      if (path === "/api/set-reader" && request.method === "POST") {
        return await handleSetReader(env, request);
      }
      if (path === "/api/set-title-author" && request.method === "POST") {
        return await handleSetTitleAuthor(env, request);
      }
      if (path === "/api/set-details" && request.method === "POST") {
        return await handleSetDetails(env, request);
      }
      if (path === "/api/set-cover" && request.method === "POST") {
        return await handleSetCover(env, request);
      }
      if (path === "/api/refresh-book" && request.method === "POST") {
        return await handleRefreshBook(env, request);
      }
      if (path === "/api/set-locked" && request.method === "POST") {
        return await handleSetLocked(env, request);
      }
      if (path === "/api/delete-book" && request.method === "POST") {
        return await handleDeleteBook(env, request);
      }
      if (path.indexOf("/covers/") === 0 && request.method === "GET") {
        return await handleCoverGet(env, path.slice("/covers/".length));
      }
      if (path === "/api/lists/create" && request.method === "POST") {
        return await handleListCreate(env, request);
      }
      if (path === "/api/lists/rename" && request.method === "POST") {
        return await handleListRename(env, request);
      }
      if (path === "/api/lists/delete" && request.method === "POST") {
        return await handleListDelete(env, request);
      }
      if (path === "/api/lists/add" && request.method === "POST") {
        return await handleListAdd(env, request);
      }
      if (path === "/api/lists/remove" && request.method === "POST") {
        return await handleListRemove(env, request);
      }
      if (path === "/api/lists/move" && request.method === "POST") {
        return await handleListMove(env, request);
      }
      if (path === "/api/lists/reorder" && request.method === "POST") {
        return await handleListReorder(env, request);
      }
      if (path === "/manifest.json") {
        return new Response(JSON.stringify(MANIFEST), {
          headers: { "Content-Type": "application/manifest+json", "X-Robots-Tag": "noindex, nofollow" },
        });
      }
      if (path === "/sw.js") {
        return new Response(SERVICE_WORKER, {
          headers: { "Content-Type": "application/javascript", "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow" },
        });
      }
      if (path === "/icon.svg" || path === "/favicon.ico") {
        return new Response(ICON_SVG, {
          headers: { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" },
        });
      }
      if (path.indexOf("/api/") === 0) {
        return jsonResponse({ ok: false, error: "Not found." }, 404);
      }
      return new Response("Not found", { status: 404 });
    } catch (err) {
      if (path.indexOf("/api/") === 0) {
        return jsonResponse({ ok: false, error: "Something went wrong on the server." }, 500);
      }
      return new Response("Something went wrong.", { status: 500 });
    }
  },

  // Nightly cover fill, daily 11:00 UTC (4:00 AM BC), after the
  // 3:30 AM BC VM sync. The scheduled handler bypasses the
  // passcode gate entirely: it never goes through the fetch router.
  async scheduled(event, env, ctx) {
    try {
      await runCoverFill(env);
    } catch (err) {
      console.log("bookshelf cover fill failed: " + (err && err.message ? err.message : err));
    }
  },
};
