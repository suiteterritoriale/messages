-- rspamadm jmapdiff <files...>: one JSON line per file with what rspamd
-- parsed: subject, From addresses, the Reply-To it checks, the URLs it
-- extracted, and for each part its type, name, encoding, the type lua_magic
-- detected, the sha256 of its decoded content and, for a text part, its text
-- and whether it was read as HTML.
local rspamd_task = require "rspamd_task"
local rspamd_util = require "rspamd_util"
local rspamd_logger = require "rspamd_logger"
local hash = require "rspamd_cryptobox_hash"
local ucl = require "ucl"

local function b64(s)
  if s == nil then return nil end
  return tostring(rspamd_util.encode_base64(s))
end

local function sha(t)
  if t == nil then return nil end
  return hash.create_specific('sha256', t):hex()
end

local function handler(args)
  local ok, err = rspamd_config:load_ucl('/usr/share/rspamd/config/rspamd.conf')
  if not ok then rspamd_logger.errx('load: %s', err); os.exit(1) end
  ok, err = rspamd_config:parse_rcl({ 'logging', 'worker' })
  if not ok then rspamd_logger.errx('rcl: %s', err); os.exit(1) end
  if os.getenv('MPA_IMAGE') and
      not rspamd_util.load_rspamd_config('/usr/share/rspamd/config/rspamd.conf') then
    -- It sets fallback_charset, which parse_rcl does not.
    rspamd_logger.errx('cannot set fallback_charset'); os.exit(1)
  end

  for _, fname in ipairs(args) do
    local out = { file = fname }
    local task = rspamd_task.create(rspamd_config, rspamadm_ev_base)
    task:set_session(rspamadm_session)
    task:set_resolver(rspamadm_dns_resolver)
    if not task:load_from_file(fname) or not task:process_message() then
      out.error = true
    else
      out.subject = b64(task:get_subject())
      local froms = {}
      for _, f in ipairs(task:get_from('mime') or {}) do
        table.insert(froms, { addr = b64(f.addr), name = b64(f.name) })
      end
      out.from = froms
      out.reply_to = b64(task:get_reply_sender())
      local urls = {}
      for _, u in ipairs(task:get_urls(true) or {}) do
        table.insert(urls, b64(tostring(u:get_text())))
      end
      out.urls = urls
      local parts = {}
      for _, p in ipairs(task:get_parts() or {}) do
        local t, st = p:get_type()
        local e = {
          type = (t or '') .. '/' .. (st or ''),
          filename = b64(p:get_filename()),
          attachment = p:is_attachment() and true or false,
          multipart = p:is_multipart() and true or false,
          message = p:is_message() and true or false,
          text = p:is_text() and true or false,
          cte = p:get_cte(),
          sha = sha(p:get_content()),
          len = p:get_length(),
          broken = p:is_broken() and true or false,
          detected = p:get_detected_ext(),
        }
        if e.text then
          local tp = p:get_text()
          e.utf = b64(tp:get_content('raw_utf'))
          e.html = tp:is_html() and true or false
          e.charset = tp:get_charset()
        end
        table.insert(parts, e)
      end
      out.parts = parts
    end
    io.write(ucl.to_format(out, 'json-compact'), '\n')
    task:destroy()
  end
end

return {
  name = 'jmapdiff',
  handler = handler,
  description = 'dump parsed parts as JSON',
}
