// 信箱 — Cloudflare Worker
// RESTful API 中继，转发 IMAP/SMTP 请求
import { connect } from "cloudflare:sockets"

// ── 环境变量 ──────────────────────────────────────────
interface Env {
  AUTH_TOKEN?: string       // 可选：未配置时跳过认证，依赖 IP 限流保护
  ALLOWED_ORIGINS: string  // 逗号分隔的 Origin 白名单
}

// ── 请求类型（与客户端 types.ts 对齐）──────────────────────
// IMAP 凭证（客户端 withCredentials 自动注入）
interface ImapCredentials {
  host: string
  port: number
  user: string
  pass: string
  tls: boolean
}

/** 邮件操作类型（与客户端 types.ts MailAction 对齐） */
type MailAction = "seen" | "unseen" | "delete" | "move" | "flag" | "unflag"

interface FetchFoldersInput extends ImapCredentials {}
interface FetchMessagesInput extends ImapCredentials {
  folder: string
  page?: number
  pageSize?: number
}
interface FetchDetailInput extends ImapCredentials {
  folder: string
}
interface MessageActionInput extends ImapCredentials {
  folder: string
  action: MailAction
  targetFolder?: string  // move 操作的目标文件夹
}
// 发送邮件（SMTP 凭证独立，字段名与客户端 SendMailWorkerInput 一致）
interface SendMailInput {
  smtpHost: string
  smtpPort: number
  smtpTls: boolean
  user: string
  pass: string
  from: string
  to: string[]
  cc: string[]
  bcc: string[]
  subject: string
  body: string
  html: boolean
}

// ── 响应类型（与客户端 types.ts 对齐）──────────────────────
interface ApiResult<T> {
  ok: boolean
  data?: T
  error?: string
}

interface MailFolder {
  name: string
  path: string
  flags: string[]
  count: number  // UNSEEN 数（-1 表示未知）
}

interface MailMessageSummary {
  uid: number
  date: string
  from: string
  fromName: string
  subject: string
  preview: string
  seen: boolean
  hasAttachment: boolean
  flags: string[]  // 与客户端一致，含 \Seen \Flagged 等
}

interface MailMessageDetail {
  uid: number
  date: string
  from: string
  fromName: string
  to: string[]
  cc: string[]
  bcc: string[]
  replyTo: string[]
  subject: string
  textBody: string
  htmlBody: string
  markdownBody: string
  hasAttachment: boolean
  flags: string[]
}

// ── IMAP 字符串转义（防止命令注入）──────────────────────
function escapeImapString(s: string): string {
  // IMAP quoted string 中需转义 \ 和 "
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')
}

// ── 邮箱地址验证（防止 SMTP 命令注入）────────────────────
function validateEmailAddress(addr: string): string {
  const cleaned = addr.trim()
  // 拒绝含空白、<>、CRLF 的地址；要求含 @ 和域名
  if (!/^[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+$/.test(cleaned)) {
    throw new Error(`无效的邮箱地址: ${cleaned}`)
  }
  return cleaned
}

// ── 请求体验证 ──────────────────────────────────────────

function validateImapCreds(input: any): ImapCredentials {
  if (!input?.host || typeof input.host !== "string") throw new Error("缺少 host")
  if (!input?.user || typeof input.user !== "string") throw new Error("缺少 user")
  if (!input?.pass || typeof input.pass !== "string") throw new Error("缺少 pass")
  if (typeof input.port !== "number") throw new Error("缺少 port")
  return input as ImapCredentials
}

function validateSendMailInput(input: any): SendMailInput {
  if (!input?.from || typeof input.from !== "string") throw new Error("缺少 from")
  if (!Array.isArray(input?.to)) throw new Error("缺少 to")
  if (!input?.subject || typeof input.subject !== "string") throw new Error("缺少 subject")
  if (!input?.body || typeof input.body !== "string") throw new Error("缺少 body")
  return input as SendMailInput
}

// ── 路由匹配 ──────────────────────────────────────────
interface RouteMatch {
  params: Record<string, string>
}

function matchRoute(pattern: string, path: string): RouteMatch | null {
  const patternParts = pattern.split("/")
  const pathParts = path.split("/")
  if (patternParts.length !== pathParts.length) return null
  const params: Record<string, string> = {}
  for (let i = 0; i < patternParts.length; i++) {
    if (patternParts[i].startsWith(":")) {
      params[patternParts[i].slice(1)] = decodeURIComponent(pathParts[i])
    } else if (patternParts[i] !== pathParts[i]) {
      return null
    }
  }
  return { params }
}

// ── CORS ──────────────────────────────────────────────
function corsHeaders(origin: string | null, env: Env): Record<string, string> {
  const allowed = env.ALLOWED_ORIGINS?.split(",").map(s => s.trim()).filter(s => s) || []
  // 未配置白名单时拒绝所有跨域请求，不再默认允许 *
  const allowOrigin = (origin && allowed.includes(origin)) ? origin : ""
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
  }
}

function isPreflight(request: Request): boolean {
  return request.method === "OPTIONS"
}

// ── 认证 ──────────────────────────────────────────────
/** 恒定时间字符串比较，防止时序攻击 */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  }
  return diff === 0
}

function checkAuth(request: Request, env: Env): boolean {
  // 未配置 AUTH_TOKEN 时跳过认证（依赖 IP 限流保护）
  if (!env.AUTH_TOKEN) return true
  const header = request.headers.get("Authorization")
  if (!header) return false
  const token = header.startsWith("Bearer ") ? header.slice(7) : header
  return timingSafeEqual(token, env.AUTH_TOKEN)
}

// ── 响应工具 ──────────────────────────────────────────
function json<T>(data: ApiResult<T>, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  })
}

function ok<T>(data: T, extraHeaders?: Record<string, string>): Response {
  return json({ ok: true, data }, 200, extraHeaders)
}

function err(message: string, status = 400, extraHeaders?: Record<string, string>): Response {
  return json({ ok: false, error: message }, status, extraHeaders)
}

/** 统一错误消息提取 */
function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** IMAP/SMTP 客户端操作通用包装：连接 → 操作 → 登出，finally 关闭 */
async function withClientHandler<T>(
  ClientClass: new (input: any) => { connect(): Promise<void>; close(): void },
  input: any,
  errorPrefix: string,
  operation: (client: any) => Promise<T>,
): Promise<Response> {
  const client = new ClientClass(input)
  try {
    const result = await withTimeout((async () => {
      await client.connect()
      const data = await operation(client)
      // SMTP 用 quit，IMAP 用 logout
      if ("logout" in client) await (client as any).logout()
      else if ("quit" in client) await (client as any).quit()
      return data
    })())
    return ok(result)
  } catch (e) {
    const msg = errorMessage(e)
    console.error(`${errorPrefix}:`, msg)  // 内部日志
    return err(errorPrefix)  // 对外只返回前缀，不泄露内部细节
  } finally {
    client.close()
  }
}

// ── 超时保护 ──────────────────────────────────────────
const TIMEOUT_MS = 30_000

function withTimeout<T>(promise: Promise<T>, ms: number = TIMEOUT_MS): Promise<T> {
  let timer: ReturnType<typeof setTimeout>
  const timeout = new Promise<T>((_, reject) => {
    timer = setTimeout(() => reject(new Error("请求超时")), ms)
  })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

// ── IP 限流 ──────────────────────────────────────────
const RATE_LIMIT_WINDOW = 60_000  // 1 分钟
const RATE_LIMIT_MAX = 30         // 每窗口最大请求数

const ipCounts = new Map<string, { count: number; resetTime: number }>()

function getClientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip")
    ?? request.headers.get("x-forwarded-for")?.split(",")[0]?.trim()
    ?? "unknown"
}

function checkRateLimit(request: Request): Response | null {
  const ip = getClientIp(request)
  const now = Date.now()
  const entry = ipCounts.get(ip)
  if (!entry || now > entry.resetTime) {
    ipCounts.set(ip, { count: 1, resetTime: now + RATE_LIMIT_WINDOW })
    return null
  }
  entry.count++
  if (entry.count > RATE_LIMIT_MAX) {
    return err("请求过于频繁，请稍后再试", 429)
  }
  return null
}

// ── 路由表 ─────────────────────────────────────────────
type Handler = (request: Request, env: Env, params: Record<string, string>) => Promise<Response>

const routes: { method: string; pattern: string; handler: Handler }[] = [
  { method: "POST", pattern: "v1/connection/test", handler: handleTest },
  { method: "POST", pattern: "v1/folders", handler: handleFolders },
  { method: "POST", pattern: "v1/folders/:folder/messages", handler: handleMessages },
  { method: "POST", pattern: "v1/messages/:uid", handler: handleDetail },
  { method: "POST", pattern: "v1/messages/:uid/actions", handler: handleAction },
  { method: "POST", pattern: "v1/messages", handler: handleSend },
]

// ── Worker 入口 ────────────────────────────────────────
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)
    const origin = request.headers.get("Origin")

    // CORS preflight
    if (isPreflight(request)) {
      return new Response(null, { status: 204, headers: corsHeaders(origin, env) })
    }

    const cHeaders = corsHeaders(origin, env)

    // IP 限流
    const rateLimited = checkRateLimit(request)
    if (rateLimited) return rateLimited

    // 认证
    if (!checkAuth(request, env)) {
      return err("Unauthorized", 401, cHeaders)
    }

    // 路由匹配
    const path = url.pathname.slice(1) // 去掉前导 /
    for (const route of routes) {
      if (request.method !== route.method) continue
      const match = matchRoute(route.pattern, path)
      if (match) {
        try {
          return await route.handler(request, env, match.params)
        } catch (e) {
          console.error("Internal error:", errorMessage(e))
          return err("内部错误", 500, cHeaders)
        }
      }
    }

    return err("Not Found", 404, cHeaders)
  },
}

// ── Handler 实现 ────────────────────────────────────────

async function handleTest(request: Request, _env: Env, _params: Record<string, string>): Promise<Response> {
  const input = validateImapCreds(await request.json())
  return withClientHandler(ImapClient, input, "连接失败", async () => {
    // 仅测试连接，无需额外操作
  })
}

async function handleFolders(request: Request, _env: Env, _params: Record<string, string>): Promise<Response> {
  const input = validateImapCreds(await request.json())
  return withClientHandler(ImapClient, input, "获取文件夹失败", async (client: ImapClient) => {
    return client.listFolders()
  })
}

async function handleMessages(request: Request, _env: Env, params: Record<string, string>): Promise<Response> {
  const folder = params.folder
  const raw = await request.json() as FetchMessagesInput
  const input: FetchMessagesInput = { ...validateImapCreds(raw), folder, page: raw.page, pageSize: raw.pageSize }
  return withClientHandler(ImapClient, input, "获取邮件列表失败", async (client: ImapClient) => {
    return client.fetchMessages(folder, input.page ?? 1, input.pageSize ?? 50)
  })
}

async function handleDetail(request: Request, _env: Env, params: Record<string, string>): Promise<Response> {
  const uid = parseInt(params.uid)
  if (isNaN(uid) || uid < 1) return err("无效的邮件 UID", 400)
  const raw = await request.json() as FetchDetailInput
  const input: FetchDetailInput = { ...validateImapCreds(raw), folder: raw.folder }
  return withClientHandler(ImapClient, input, "获取邮件详情失败", async (client: ImapClient) => {
    return client.fetchDetail(input.folder, uid)
  })
}

async function handleAction(request: Request, _env: Env, params: Record<string, string>): Promise<Response> {
  const uid = parseInt(params.uid)
  if (isNaN(uid) || uid < 1) return err("无效的邮件 UID", 400)
  const raw = await request.json() as MessageActionInput
  const input: MessageActionInput = { ...validateImapCreds(raw), folder: raw.folder, action: raw.action, targetFolder: raw.targetFolder }
  return withClientHandler(ImapClient, input, "操作失败", async (client: ImapClient) => {
    await client.messageAction(input.folder, uid, input.action, input.targetFolder)
    return { done: true }
  })
}

async function handleSend(request: Request, _env: Env, _params: Record<string, string>): Promise<Response> {
  const input = validateSendMailInput(await request.json())
  return withClientHandler(SmtpClient, input, "发送失败", async (client: SmtpClient) => {
    await client.send(input)
    return { sent: true }
  })
}

// ── TCP 行协议基类 ──────────────────────────────────────

class LineSocket {
  protected reader!: ReadableStreamDefaultReader<Uint8Array>
  protected writer!: WritableStreamDefaultWriter<Uint8Array>
  protected socket: any
  // ⚠️ buffer 为 Uint8Array，避免多字节字符 TCP 分包截断问题
  protected buf: Uint8Array = new Uint8Array(0)
  protected decoder = new TextDecoder()
  protected encoder = new TextEncoder()

  protected async sendRaw(data: string): Promise<void> {
    await this.writer.write(this.encoder.encode(data))
  }

  /** 字节感知的行读取 — 在 Uint8Array buffer 中找 \r\n 边界 */
  protected async readLine(): Promise<string> {
    while (true) {
      for (let i = 0; i < this.buf.length - 1; i++) {
        if (this.buf[i] === 0x0d && this.buf[i + 1] === 0x0a) {
          const line = this.decoder.decode(this.buf.slice(0, i))
          this.buf = this.buf.slice(i + 2)
          return line
        }
      }
      const { value, done } = await this.reader.read()
      if (done) throw new Error("连接已关闭")
      const merged = new Uint8Array(this.buf.length + value.length)
      merged.set(this.buf)
      merged.set(value, this.buf.length)
      this.buf = merged
    }
  }

  close(): void {
    try { this.reader?.cancel() } catch {}
    try { this.writer?.close() } catch {}
    try { this.socket?.close() } catch {}
  }
}

// ── IMAP 客户端 ────────────────────────────────────────

class ImapClient extends LineSocket {
  private tagCounter = 0

  constructor(private config: ImapCredentials) {}

  private nextTag(): string {
    return `A${String(this.tagCounter++).padStart(4, "0")}`
  }

  async connect(): Promise<void> {
    this.socket = connect(
      { hostname: this.config.host, port: this.config.port },
      this.config.tls ? { secureTransport: "on" } : { secureTransport: "starttls" }
    )
    const readable = this.socket.readable
    const writable = this.socket.writable
    this.reader = readable.getReader()
    this.writer = writable.getWriter()

    // 读取服务器问候
    const greeting = await this.readLine()
    if (!greeting.startsWith("* OK")) {
      throw new Error(`IMAP 问候失败: ${greeting}`)
    }

    // STARTTLS 升级（非隐式 TLS）
    if (!this.config.tls) {
      const tag = this.nextTag()
      await this.send(`${tag} STARTTLS`)
      await this.expectOk(tag)
      await this.socket.startTls()
      // 重新获取 reader/writer（TLS 升级后流变了）
      this.reader.releaseLock()
      this.writer.releaseLock()
      this.reader = this.socket.readable.getReader()
      this.writer = this.socket.writable.getWriter()
    }

    // 登录 — 使用 literal 语法避免引号注入
    const tag = this.nextTag()
    const userBytes = this.encoder.encode(this.config.user)
    const passBytes = this.encoder.encode(this.config.pass)
    await this.sendRaw(`${tag} LOGIN {${userBytes.length}}\r\n`)
    await this.readLine()  // + Ready
    await this.writer.write(userBytes)
    await this.sendRaw("\r\n")
    // 部分服务器要求两次 literal，部分接受 inline；这里用两次 literal
    await this.readLine()  // + Ready (for password)
    await this.writer.write(passBytes)
    await this.sendRaw("\r\n")
    await this.expectOk(tag)
  }

  // ── IMAP 协议层 ──────────────────────────────────────

  private async send(line: string): Promise<void> {
    await this.sendRaw(`${line}\r\n`)
  }

  /** 读取直到收到指定 tag 的完成响应 */
  private async readUntilTag(tag: string): Promise<string[]> {
    const lines: string[] = []
    while (true) {
      const line = await this.readLine()
      lines.push(line)
      if (line.startsWith(`${tag} `)) break
    }
    return lines
  }

  private async expectOk(tag: string): Promise<string[]> {
    const lines = await this.readUntilTag(tag)
    const last = lines[lines.length - 1]
    if (last.startsWith(`${tag} OK`)) return lines
    throw new Error(`IMAP 错误: ${last}`)
  }

  // ── 文件夹操作 ──────────────────────────────────────

  async listFolders(): Promise<MailFolder[]> {
    const tag = this.nextTag()
    await this.send(`${tag} LIST "" "*"`)
    const lines = await this.expectOk(tag)

    const folders: MailFolder[] = []
    for (const line of lines) {
      // * LIST (flags) "/" "name"
      const match = line.match(/\* LIST \(([^)]*)\) "([^"]*)" "([^"]*)"/)
      if (match) {
        const flags = match[1] ? match[1].split(/\s+/) : []
        const name = match[3]
        folders.push({ name, path: name, flags, count: -1 })
      }
    }

    // 获取未读计数
    for (const folder of folders) {
      try {
        const count = await this.getUnseenCount(folder.path)
        folder.count = count
      } catch {
        folder.count = -1
      }
    }

    return folders
  }

  private async getUnseenCount(folderPath: string): Promise<number> {
    const tag = this.nextTag()
    await this.send(`${tag} STATUS "${escapeImapString(folderPath)}" (UNSEEN)`)
    const lines = await this.expectOk(tag)
    for (const line of lines) {
      const match = line.match(/UNSEEN (\d+)/)
      if (match) return parseInt(match[1])
    }
    return -1
  }

  private async selectFolder(folderPath: string): Promise<void> {
    const tag = this.nextTag()
    await this.send(`${tag} SELECT "${escapeImapString(folderPath)}"`)
    await this.expectOk(tag)
  }

  // ── 邮件获取 ────────────────────────────────────────

  async fetchMessages(folder: string, page: number, pageSize: number): Promise<MailMessageSummary[]> {
    // 分页边界保护
    page = Math.max(1, page)
    pageSize = Math.min(Math.max(1, pageSize), 200)

    await this.selectFolder(folder)

    // 获取 UID 列表
    const tag0 = this.nextTag()
    await this.send(`${tag0} FETCH 1:* (UID)`)
    const uidLines = await this.expectOk(tag0)

    const uids: number[] = []
    for (const line of uidLines) {
      const match = line.match(/UID (\d+)/)
      if (match) uids.push(parseInt(match[1]))
    }

    // 分页（倒序，最新邮件在前）
    uids.sort((a, b) => b - a)
    const start = (page - 1) * pageSize
    const pageUids = uids.slice(start, start + pageSize)
    if (pageUids.length === 0) return []

    // 批量获取摘要
    const uidSet = pageUids.join(",")
    const tag2 = this.nextTag()
    await this.send(`${tag2} UID FETCH ${uidSet} (ENVELOPE FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE)])`)
    const fetchLines = await this.expectOk(tag2)

    return this.parseMessageSummaries(fetchLines)
  }

  // ── 解析器 ────────────────────────────────────────────

  private parseMessageSummaries(lines: string[]): MailMessageSummary[] {
    const summaries: MailMessageSummary[] = []
    let current: Partial<MailMessageSummary> | null = null
    let currentUid = 0

    for (const line of lines) {
      // UID
      const uidMatch = line.match(/UID (\d+)/)
      if (uidMatch) {
        if (current && currentUid) {
          summaries.push(current as MailMessageSummary)
        }
        currentUid = parseInt(uidMatch[1])
        current = { uid: currentUid, from: "", fromName: "", subject: "", date: "", seen: false, hasAttachment: false, preview: "", flags: [] }
      }

      if (!current) continue

      // FLAGS — 存入 flags 数组，同时派生 seen/hasAttachment
      const flagsMatch = line.match(/FLAGS \(([^)]*)\)/)
      if (flagsMatch) {
        const flags = flagsMatch[1] ? flagsMatch[1].split(/\s+/) : []
        current.flags = flags
        current.seen = flags.includes("\\Seen")
        current.hasAttachment = flags.includes("\\Attachment") || flags.includes("$Attachment")
      }

      // Subject
      const subjMatch = line.match(/Subject:\s*(.+)/i)
      if (subjMatch) current.subject = this.decodeMimeHeader(subjMatch[1])

      // From
      const fromMatch = line.match(/From:\s*(.+)/i)
      if (fromMatch) {
        const parsed = this.parseAddress(fromMatch[1])
        current.from = parsed.email
        current.fromName = parsed.name || parsed.email
      }

      // Date
      const dateMatch = line.match(/Date:\s*(.+)/i)
      if (dateMatch) current.date = new Date(dateMatch[1]).toISOString()
    }

    if (current && currentUid) {
      summaries.push(current as MailMessageSummary)
    }

    return summaries
  }

  private parseAddress(raw: string): { name: string; email: string } {
    // "Name" <email> or email
    const match = raw.match(/"([^"]*)"\s*<([^>]+)>/)
    if (match) return { name: this.decodeMimeHeader(match[1]), email: match[2] }
    const match2 = raw.match(/<([^>]+)>/)
    if (match2) return { name: "", email: match2[1] }
    return { name: "", email: raw.trim() }
  }

  private decodeMimeHeader(raw: string): string {
    // =?charset?B/Q?encoded?=
    return raw.replace(/=\?([^?]+)\?([BQ])\?([^?]+)\?=/gi, (_match, charset, encoding, text) => {
      try {
        if (encoding.toUpperCase() === "B") {
          return new TextDecoder(charset).decode(Uint8Array.from(atob(text), c => c.charCodeAt(0)))
        }
        return decodeURIComponent(text.replace(/_/g, " ").replace(/=/g, "%"))
      } catch {
        return text
      }
    })
  }

  // ── 邮件详情 ────────────────────────────────────────

  async fetchDetail(folder: string, uid: number): Promise<MailMessageDetail> {
    await this.selectFolder(folder)

    // 单次 FETCH 获取 FLAGS + BODY，避免两次往返
    const tag = this.nextTag()
    await this.send(`${tag} UID FETCH ${uid} (FLAGS BODY.PEEK[])`)

    // 读取 FLAGS 行
    let flags: string[] = []
    let bodySize = -1
    while (true) {
      const line = await this.readLine()
      const flagsMatch = line.match(/FLAGS \(([^)]*)\)/)
      if (flagsMatch) flags = flagsMatch[1] ? flagsMatch[1].split(/\s+/) : []
      // 匹配 literal 大小标记
      const literalMatch = line.match(/\{(\d+)\}\s*$/)
      if (literalMatch) {
        bodySize = parseInt(literalMatch[1])
        break
      }
      // tagged 完成行（无 BODY 的情况）
      if (line.startsWith(`${tag} `)) {
        return {
          uid, from: "", fromName: "", to: [], cc: [], bcc: [], replyTo: [],
          subject: "(无主题)",
          date: new Date().toISOString(),
          textBody: "", htmlBody: "", markdownBody: "",
          hasAttachment: false, flags,
        }
      }
    }

    // 按字节数精确读取 literal body
    let rawBody = ""
    if (bodySize >= 0) {
      rawBody = await this.readLiteralBytes(bodySize)
      await this.readUntilTag(tag)
    }

    // 解析 MIME body（单次 split，提取 text/html/attachment）
    const { textBody, htmlBody, hasAttachment } = this.parseMimeParts(rawBody)
    // ⚠️ markdownBody 为空字符串表示"无 Markdown 可用"（无 HTML 源或转换失败），
    // 消费方应回退到 textBody（见 MessageDetailView.tsx）
    const markdownBody = htmlBody ? htmlToMarkdown(htmlBody) : ""

    // 从 rawBody headers 中解析 from/to/cc/date/subject
    const headerSection = rawBody.split(/\r\n\r\n/)[0] || ""
    let from = ""
    let fromName = ""
    let to: string[] = []
    let cc: string[] = []
    let bcc: string[] = []
    let replyTo: string[] = []
    let date = ""
    let subject = ""

    const headerFrom = headerSection.match(/From:\s*(.+)/i)
    if (headerFrom) {
      const parsed = this.parseAddress(headerFrom[1])
      from = parsed.email
      fromName = parsed.name || parsed.email
    }
    const headerTo = headerSection.match(/To:\s*(.+)/i)
    if (headerTo) to = this.parseAddressList(headerTo[1])
    const headerCc = headerSection.match(/Cc:\s*(.+)/i)
    if (headerCc) cc = this.parseAddressList(headerCc[1])
    const headerBcc = headerSection.match(/Bcc:\s*(.+)/i)
    if (headerBcc) bcc = this.parseAddressList(headerBcc[1])
    const headerReplyTo = headerSection.match(/Reply-To:\s*(.+)/i)
    if (headerReplyTo) replyTo = this.parseAddressList(headerReplyTo[1])
    const headerDate = headerSection.match(/Date:\s*(.+)/i)
    if (headerDate) date = new Date(headerDate[1]).toISOString()
    const headerSubject = headerSection.match(/Subject:\s*(.+)/i)
    if (headerSubject) subject = this.decodeMimeHeader(headerSubject[1])

    return {
      uid,
      from: from || "",
      fromName: fromName || from || "",
      to, cc, bcc, replyTo,
      subject: subject || "(无主题)",
      date: date || new Date().toISOString(),
      textBody, htmlBody, markdownBody,
      hasAttachment, flags,
    }
  }

  /** 按字节数精确读取 IMAP literal（解决 BODY[] 中含 \r\n 被错误切分的问题） */
  private async readLiteralBytes(count: number): Promise<string> {
    let remaining = count
    const chunks: Uint8Array[] = []

    if (this.buf.length > 0 && remaining > 0) {
      const take = Math.min(this.buf.length, remaining)
      chunks.push(this.buf.slice(0, take))
      this.buf = this.buf.slice(take)
      remaining -= take
    }

    while (remaining > 0) {
      const { value, done } = await this.reader.read()
      if (done) throw new Error("IMAP 连接已关闭（读取 literal 时）")
      const take = Math.min(value.length, remaining)
      chunks.push(value.slice(0, take))
      // 多余字节放回 buf
      if (value.length > take) {
        const leftover = value.slice(take)
        const merged = new Uint8Array(this.buf.length + leftover.length)
        merged.set(this.buf)
        merged.set(leftover, this.buf.length)
        this.buf = merged
      }
      remaining -= take
    }

    // 合并并解码
    const total = chunks.reduce((sum, c) => sum + c.length, 0)
    const merged = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) {
      merged.set(chunk, offset)
      offset += chunk.length
    }
    return this.decoder.decode(merged)
  }

  /** 单次遍历 MIME parts，提取 text/html/attachment 信息 */
  private parseMimeParts(raw: string): { textBody: string; htmlBody: string; hasAttachment: boolean } {
    const parts = raw.split(/--[^ \t\r\n]+/)
    let textBody = ""
    let htmlBody = ""
    let hasAttachment = false

    for (const part of parts) {
      const ctMatch = part.match(/Content-Type:\s*([^;\r\n]+)/i)
      if (!ctMatch) continue
      const ct = ctMatch[1].trim().toLowerCase()

      // 附件检测
      if (/Content-Disposition:\s*attachment/i.test(part)) {
        hasAttachment = true
        continue
      }
      if (!ct.startsWith("text/") && !ct.startsWith("multipart/")) {
        hasAttachment = true
        continue
      }

      const bodyStart = part.indexOf("\r\n\r\n")
      if (bodyStart < 0) continue
      let body = part.slice(bodyStart + 4).trim()

      if (ct === "text/plain" && !textBody) {
        // 去除 quoted-printable 编码
        body = body.replace(/=\r\n/g, "")
        body = body.replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
        textBody = body
      } else if (ct === "text/html" && !htmlBody) {
        htmlBody = body
      }
    }

    // 无 multipart，直接返回
    if (!textBody && !htmlBody && !hasAttachment) {
      const bodyStart = raw.indexOf("\r\n\r\n")
      if (bodyStart >= 0) textBody = raw.slice(bodyStart + 4).trim()
      else textBody = raw.trim()
    }

    return { textBody, htmlBody, hasAttachment }
  }

  /** 解析地址列表（To/Cc 字段可能含多个地址） */
  private parseAddressList(raw: string): string[] {
    return raw.split(/,\s*/)
      .map(part => {
        const match = part.match(/<([^>]+)>/)
        return match ? match[1] : part.trim()
      })
      .filter(s => s.includes("@"))
  }

  // ── 邮件操作 ────────────────────────────────────────

  async messageAction(folder: string, uid: number, action: MailAction, targetFolder?: string): Promise<void> {
    await this.selectFolder(folder)

    const tag = this.nextTag()
    switch (action) {
      case "seen":
        await this.send(`${tag} UID STORE ${uid} +FLAGS (\\Seen)`)
        break
      case "unseen":
        await this.send(`${tag} UID STORE ${uid} -FLAGS (\\Seen)`)
        break
      case "flag":
        await this.send(`${tag} UID STORE ${uid} +FLAGS (\\Flagged)`)
        break
      case "unflag":
        await this.send(`${tag} UID STORE ${uid} -FLAGS (\\Flagged)`)
        break
      case "delete":
        await this.send(`${tag} UID STORE ${uid} +FLAGS (\\Deleted)`)
        await this.expectOk(tag)
        const tag2 = this.nextTag()
        await this.send(`${tag2} EXPUNGE`)
        await this.expectOk(tag2)
        return
      case "move":
        if (!targetFolder) throw new Error("move 操作需要 targetFolder")
        // IMAP MOVE 命令（RFC 6851），不支持则回退到 COPY+DELETE
        await this.send(`${tag} UID MOVE ${uid} "${escapeImapString(targetFolder)}"`)
        try {
          await this.expectOk(tag)
        } catch {
          // 回退：COPY + STORE \Deleted + EXPUNGE
          const tag3 = this.nextTag()
          await this.send(`${tag3} UID COPY ${uid} "${escapeImapString(targetFolder)}"`)
          await this.expectOk(tag3)
          const tag4 = this.nextTag()
          await this.send(`${tag4} UID STORE ${uid} +FLAGS (\\Deleted)`)
          await this.expectOk(tag4)
          const tag5 = this.nextTag()
          await this.send(`${tag5} EXPUNGE`)
          await this.expectOk(tag5)
        }
        return
      default: {
        const _exhaustive: never = action
        throw new Error(`未知的邮件操作: ${_exhaustive}`)
      }
    }
    await this.expectOk(tag)
  }

  async logout(): Promise<void> {
    const tag = this.nextTag()
    await this.send(`${tag} LOGOUT`)
    try { await this.readUntilTag(tag) } catch {}
  }
}

// ── SMTP 客户端 ────────────────────────────────────────
class SmtpClient extends LineSocket {
  constructor(private config: { smtpHost: string; smtpPort: number; smtpTls: boolean; user: string; pass: string }) {}

  async connect(): Promise<void> {
    this.socket = connect(
      { hostname: this.config.smtpHost, port: this.config.smtpPort },
      this.config.smtpTls ? { secureTransport: "on" } : { secureTransport: "starttls" }
    )
    this.reader = this.socket.readable.getReader()
    this.writer = this.socket.writable.getWriter()

    // 读取服务器问候
    const greeting = await this.readResponse()
    if (!greeting.startsWith("220")) {
      throw new Error(`SMTP 问候失败: ${greeting}`)
    }

    // EHLO
    await this.sendCommand("EHLO mail-worker.local")

    // STARTTLS（非隐式 TLS）
    if (!this.config.smtpTls) {
      await this.sendCommand("STARTTLS")
      await this.socket.startTls()
      this.reader.releaseLock()
      this.writer.releaseLock()
      this.reader = this.socket.readable.getReader()
      this.writer = this.socket.writable.getWriter()
      // TLS 后重新 EHLO
      await this.sendCommand("EHLO mail-worker.local")
    }

    // AUTH LOGIN — 必须先读取服务器 challenge 再发送凭证
    const authResp = await this.sendCommand("AUTH LOGIN")
    if (!authResp.startsWith("334")) {
      throw new Error(`SMTP AUTH LOGIN 失败: ${authResp}`)
    }
    // 服务器返回 334 VXNlcm5hbWU6:（base64 编码的 "Username:"）
    await this.sendCommand(btoa(this.config.user))
    // 服务器返回 334 UGFzc3dvcmQ6:（base64 编码的 "Password:"）
    const passResp = await this.readResponse()
    if (!passResp.startsWith("334") && !passResp.startsWith("235")) {
      throw new Error(`SMTP AUTH 密码阶段失败: ${passResp}`)
    }
    // 如果返回 334，发送密码；如果已 235 则认证完成（某些服务器合并响应）
    if (passResp.startsWith("334")) {
      const finalResp = await this.sendCommand(btoa(this.config.pass))
      if (!finalResp.startsWith("235")) {
        throw new Error(`SMTP AUTH 失败: ${finalResp}`)
      }
    }
  }

  async send(input: SendMailInput): Promise<void> {
    // MAIL FROM（验证地址防止 SMTP 命令注入）
    await this.sendCommand(`MAIL FROM:<${validateEmailAddress(input.from)}>`)

    // RCPT TO
    for (const recipient of [...input.to, ...input.cc, ...input.bcc]) {
      await this.sendCommand(`RCPT TO:<${validateEmailAddress(recipient)}>`)
    }

    // DATA
    const dataResp = await this.sendCommand("DATA")
    if (!dataResp.startsWith("354")) {
      throw new Error(`SMTP DATA 失败: ${dataResp}`)
    }

    // 构建邮件内容
    const lines: string[] = [
      `From: ${input.from}`,
      `To: ${input.to.join(", ")}`,
      ...(input.cc.length ? [`Cc: ${input.cc.join(", ")}`] : []),
      `Subject: =?UTF-8?B?${btoa(unescape(encodeURIComponent(input.subject)))}?=`,
      `Date: ${new Date().toUTCString()}`,
      `MIME-Version: 1.0`,
      `Content-Type: text/plain; charset=UTF-8`,
      `Content-Transfer-Encoding: 8bit`,
      "",
      input.body,
      ".",
    ]
    await this.sendRaw(lines.join("\r\n") + "\r\n")
    const endResp = await this.readResponse()
    if (!endResp.startsWith("250")) {
      throw new Error(`SMTP 发送失败: ${endResp}`)
    }
  }

  async quit(): Promise<void> {
    try { await this.sendCommand("QUIT") } catch {}
  }

  private async sendCommand(cmd: string): Promise<string> {
    await this.sendRaw(`${cmd}\r\n`)
    return this.readResponse()
  }

  /** SMTP 响应读取 — 基于基类 readLine，增加多行响应处理 */
  private async readResponse(): Promise<string> {
    while (true) {
      const line = await this.readLine()
      // SMTP 多行响应：状态码后跟 "-" 表示续行
      if (line.length >= 4 && line[3] === "-") continue
      return line
    }
  }
}

// ── HTML → Markdown 转换器 ─────────────────────────────
// ⚠️ 基于正则的简易转换，不处理所有 HTML 边界情况。
// 无法识别的标签降级为移除标签保留文本。
function htmlToMarkdown(html: string): string {
  if (!html) return ""

  // 去除 style/script 标签内容
  let md = html.replace(/<style[^>]*>[\s\S]*?<\/style>/gi, "")
  md = md.replace(/<script[^>]*>[\s\S]*?<\/script>/gi, "")

  // 块级标签
  md = md.replace(/<h1[^>]*>([\s\S]*?)<\/h1>/gi, "\n# $1\n")
  md = md.replace(/<h2[^>]*>([\s\S]*?)<\/h2>/gi, "\n## $1\n")
  md = md.replace(/<h3[^>]*>([\s\S]*?)<\/h3>/gi, "\n### $1\n")
  md = md.replace(/<h4[^>]*>([\s\S]*?)<\/h4>/gi, "\n#### $1\n")
  md = md.replace(/<h5[^>]*>([\s\S]*?)<\/h5>/gi, "\n##### $1\n")
  md = md.replace(/<h6[^>]*>([\s\S]*?)<\/h6>/gi, "\n###### $1\n")

  // 段落
  md = md.replace(/<p[^>]*>([\s\S]*?)<\/p>/gi, "\n$1\n")

  // 换行
  md = md.replace(/<br\s*\/?>/gi, "\n")

  // 加粗/斜体
  md = md.replace(/<(strong|b)[^>]*>([\s\S]*?)<\/(strong|b)>/gi, "**$2**")
  md = md.replace(/<(em|i)[^>]*>([\s\S]*?)<\/(em|i)>/gi, "*$2*")

  // 链接
  md = md.replace(/<a[^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/gi, "[$2]($1)")

  // 图片
  md = md.replace(/<img[^>]*src="([^"]*)"[^>]*alt="([^"]*)"[^>]*\/?>/gi, "![$2]($1)")
  md = md.replace(/<img[^>]*src="([^"]*)"[^>]*\/?>/gi, "![]($1)")

  // 列表
  md = md.replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, "- $1\n")
  md = md.replace(/<\/?(ul|ol)[^>]*>/gi, "\n")

  // 引用
  md = md.replace(/<blockquote[^>]*>([\s\S]*?)<\/blockquote>/gi, (_, content) => {
    return content.split("\n").map((l: string) => `> ${l}`).join("\n") + "\n"
  })

  // 代码
  md = md.replace(/<code[^>]*>([\s\S]*?)<\/code>/gi, "`$1`")
  md = md.replace(/<pre[^>]*>([\s\S]*?)<\/pre>/gi, "```\n$1\n```\n")

  // 水平线
  md = md.replace(/<hr\s*\/?>/gi, "\n---\n")

  // 去除剩余标签（降级：保留文本内容）
  md = md.replace(/<\/?[^>]+>/g, "")

  // 解码 HTML 实体
  md = md.replace(/&amp;/g, "&")
  md = md.replace(/&lt;/g, "<")
  md = md.replace(/&gt;/g, ">")
  md = md.replace(/&quot;/g, '"')
  md = md.replace(/&#39;/g, "'")
  md = md.replace(/&nbsp;/g, " ")

  // 清理多余空行
  md = md.replace(/\n{3,}/g, "\n\n")

  return md.trim()
}
