/**
 * JSON Storage Module for Detect2night.
 *
 * Cloud data lives in Supabase (one row per signed-in user, protected by RLS).
 * The browser keeps a local cache of that row under a key that includes the user's id,
 * so one account's cached workspace is never read by another account on the same browser.
 * Anonymous / offline-demo mode (Supabase not configured) uses the legacy cache key and the
 * static data/store.json fallback.
 */
(function (global) {
  "use strict";

  // Legacy key: now used ONLY for anonymous / offline-demo mode. Signed-in users get "<key>:<userId>".
  const LEGACY_KEY = "brainstormdf_json_store_v1";
  const STATIC_JSON_URL = "./data/store.json";

  let storageMode = "json-local";
  let activeUserId = null;
  let pendingSaves = 0;
  let lastSaveFailed = false;
  let saveChain = Promise.resolve();
  const cloudTable = (global.DETECT2DAY_SUPABASE || {}).dataTable || "detect2night_user_data";

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function cacheKey(userId) {
    return userId ? LEGACY_KEY + ":" + userId : LEGACY_KEY;
  }

  function getClient() {
    return global.Detect2nightAuth && global.Detect2nightAuth.client;
  }

  function isValidStore(data) {
    return Boolean(
      data &&
      typeof data === "object" &&
      Array.isArray(data.cases) &&
      Array.isArray(data.evidence) &&
      Array.isArray(data.timeline) &&
      Array.isArray(data.threats)
    );
  }

  function normalizeStore(data) {
    if (!Array.isArray(data.phishingScans)) {
      data.phishingScans = clone(global.BRAINSTORMDF_SEED.phishingScans || []);
    }
    return data;
  }

  function readLocalJson(key) {
    try {
      const raw = localStorage.getItem(key);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      return isValidStore(parsed) ? parsed : null;
    } catch (_) {
      return null;
    }
  }

  function writeLocalJson(data, key) {
    try {
      localStorage.setItem(key, JSON.stringify(data));
    } catch (_) {}
  }

  /* Placeholder workspace (demo seed, memory only). Never reads or writes browser storage. */
  function blank() {
    return normalizeStore(clone(global.BRAINSTORMDF_SEED));
  }

  /* Anonymous / offline-demo startup. Not used for signed-in users. */
  async function init() {
    const local = readLocalJson(LEGACY_KEY);
    if (local) {
      storageMode = global.location && global.location.protocol.startsWith("http") ? "json-static" : "json-local";
      return normalizeStore(local);
    }

    if (global.location && global.location.protocol.startsWith("http")) {
      try {
        const staticRes = await fetch(STATIC_JSON_URL, { cache: "no-store" });
        if (staticRes.ok) {
          const staticData = await staticRes.json();
          if (isValidStore(staticData)) {
            storageMode = "json-static";
            const normalized = normalizeStore(staticData);
            writeLocalJson(normalized, LEGACY_KEY);
            return normalized;
          }
        }
      } catch (_) {}
    }

    const seed = blank();
    storageMode = "json-local";
    writeLocalJson(seed, LEGACY_KEY);
    return seed;
  }

  /* Signed-in startup. Cloud is the source of truth; any failure is thrown (no fallback to another user's cache). */
  async function initForUser(userId) {
    const client = getClient();
    if (!client || !userId) throw new Error("Cloud storage is not available. Check js/supabase-config.js.");
    const { data, error } = await client.from(cloudTable).select("data").eq("user_id", userId).maybeSingle();
    if (error) throw error;

    let state;
    if (data && isValidStore(data.data)) {
      state = normalizeStore(data.data);
    } else {
      state = blank();
      const { error: insertError } = await client.from(cloudTable).upsert({ user_id: userId, data: state, updated_at: new Date().toISOString() }, { onConflict: "user_id" });
      if (insertError) throw insertError;
    }

    activeUserId = userId;
    storageMode = "supabase";
    lastSaveFailed = false;
    writeLocalJson(state, cacheKey(userId));
    return state;
  }

  /**
   * Save the workspace. The local cache is written immediately; the cloud upsert runs in a serialized
   * queue so saves never overlap or arrive out of order. Returns a promise that rejects if the cloud
   * save fails (callers decide how to report it).
   */
  function save(state) {
    const client = getClient();
    const uid = activeUserId;

    // Supabase configured but nobody signed in: never persist anywhere.
    if (client && !uid) return Promise.resolve({ ok: false, skipped: true, mode: storageMode });

    writeLocalJson(state, cacheKey(uid));
    if (!client) return Promise.resolve({ ok: true, mode: storageMode });

    pendingSaves++;
    const run = async () => {
      // The user signed out (or switched) while this save was queued: do not write their data.
      if (activeUserId !== uid) return { ok: false, skipped: true, mode: storageMode };
      const { error } = await client.from(cloudTable).upsert({ user_id: uid, data: state, updated_at: new Date().toISOString() }, { onConflict: "user_id" });
      if (error) throw error;
      return { ok: true, mode: "supabase" };
    };
    const task = saveChain.then(run, run);
    saveChain = task.then(() => {}, () => {});
    return task.then(
      (result) => { pendingSaves--; if (result.ok) lastSaveFailed = false; return result; },
      (error) => { pendingSaves--; lastSaveFailed = true; throw error; }
    );
  }

  /* Wait for every queued save to settle (never rejects). */
  function flush() {
    return saveChain;
  }

  function hasUnsyncedChanges() {
    return lastSaveFailed;
  }

  /* Forget the signed-in user (call on sign out). */
  function clearSession() {
    activeUserId = null;
    storageMode = "json-local";
    lastSaveFailed = false;
  }

  /* Returns a fresh demo workspace. The caller assigns it and calls persist(). */
  async function reset() {
    return blank();
  }

  function exportJson(state, filename) {
    const content = JSON.stringify(state, null, 2);
    const blob = new Blob([content], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "detect2night-store.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /* Validates an imported file and returns it. The caller assigns it and calls persist(). */
  async function importJson(file) {
    const text = await file.text();
    const parsed = JSON.parse(text);
    if (!isValidStore(parsed)) {
      throw new Error("Invalid Detect2night JSON store format.");
    }
    return parsed;
  }

  function getModeInfo() {
    if (storageMode === "supabase") {
      if (pendingSaves > 0) return { mode: storageMode, label: "Supabase · Saving…" };
      if (lastSaveFailed) return { mode: storageMode, label: "Supabase · Not saved" };
      return { mode: storageMode, label: "Supabase · Cloud Sync" };
    }
    if (storageMode === "json-static") {
      return { mode: storageMode, label: "JSON Module · Browser Store" };
    }
    return { mode: storageMode, label: "JSON Module · Local Store" };
  }

  global.JsonStorage = {
    init,
    initForUser,
    blank,
    save,
    flush,
    hasUnsyncedChanges,
    clearSession,
    reset,
    exportJson,
    importJson,
    getModeInfo
  };
})(window);
