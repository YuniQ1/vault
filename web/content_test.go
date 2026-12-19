package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// 说明：以下断言守护的是「页面契约」，不是像素级文案。
// 2026-11-10 UI/UX 重做后同步更新（tasks/20261110-01-vault-cli-session-and-web-ux）。
// 2026-12-10 棱镜外壳推倒重做后追加概览/主题/分组导航契约（tasks/20261210-03-vault-prism-redesign）。

func mustRead(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCredentialIndexPageHasSearchPaginationAndNoValues(t *testing.T) {
	text := mustRead(t, "static/index.html")
	for _, want := range []string{
		`data-tab="credentials"`, "credential-search", "credential-prev", "credential-next",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("credential page missing %q", want)
		}
	}
	if strings.Contains(text, "secret_ct") {
		t.Fatal("page must not expose secret_ct")
	}
}

// 回归（2026-11-10）：解锁后翻页翻出加密列表的根因是页面里存在两份列表容器。
// 页面 MUST 只有一个列表容器，明文与加密态由同一容器按状态切换渲染。
func TestCredentialPageHasExactlyOneListContainer(t *testing.T) {
	text := mustRead(t, "static/index.html")
	if n := strings.Count(text, `id="credential-list"`); n != 1 {
		t.Fatalf("必须只有一个条目列表容器，实际 %d 个", n)
	}
	for _, forbidden := range []string{"credential-groups", "credential-body", "credential-table"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("不应再存在第二份列表容器 %q", forbidden)
		}
	}
	// 分页控件只有一组，锁定态与解锁态共用
	if n := strings.Count(text, `id="credential-prev"`); n != 1 {
		t.Fatalf("分页控件必须只有一组，实际 %d 组", n)
	}
}

// 解锁与复制必须是分离的动作：解锁后才能逐个字段显示/复制。
func TestUnlockAndCopyAreSeparateActions(t *testing.T) {
	text := mustRead(t, "static/index.html")
	for _, want := range []string{`id="master-password"`, `id="unlock-btn"`, `id="lock-btn"`} {
		if !strings.Contains(text, want) {
			t.Errorf("unlock UI missing %q", want)
		}
	}
	if strings.Contains(text, "解锁并复制") {
		t.Fatal("unlock and copy must be separate actions")
	}
	// 危险操作区仍然保留且默认收起
	if !strings.Contains(text, "账户管理") || !strings.Contains(text, `id="account-admin"`) {
		t.Error("account admin danger zone missing")
	}
}

// 未登录页与说明区必须交代三种模式的差异与零知识边界。
func TestLandingExplainsModesAIAndMergeWithoutSecretPath(t *testing.T) {
	text := mustRead(t, "static/index.html")
	for _, want := range []string{"离线", "在线", "lkv login", "lkv set", "lkv exec", "字段自动合并"} {
		if !strings.Contains(text, want) {
			t.Errorf("landing missing %q", want)
		}
	}
	// 零知识边界必须写明：网页不做服务端解密、主密码不落本地存储
	for _, want := range []string{"不上传服务器", "浏览器内存"} {
		if !strings.Contains(text, want) {
			t.Errorf("security boundary copy missing %q", want)
		}
	}
}

// 前端脚本不得把主密码或明文持久化到任何本地存储。
func TestScriptNeverPersistsSecrets(t *testing.T) {
	text := mustRead(t, "static/app.js")
	for _, forbidden := range []string{"localStorage", "sessionStorage", "document.cookie"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("app.js must not use %s", forbidden)
		}
	}
}

// 页面不得引用任何第三方外部资源（离线可用、无供应链引入）。
// 只检查真正的资源属性；页面里展示的安装命令不是资源引用。
func TestPageLoadsNoThirdPartyAssets(t *testing.T) {
	html := mustRead(t, "static/index.html")
	for _, line := range strings.Split(html, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(line, "beian.miit.gov.cn") {
			continue
		}
		for _, attr := range []string{`src="http`, `href="http`, `srcset="http`} {
			if strings.Contains(lower, attr) {
				t.Errorf("static/index.html 引用了外部资源：%s", strings.TrimSpace(line))
			}
		}
	}
	css := mustRead(t, "static/style.css")
	for _, line := range strings.Split(css, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "url(http") || strings.Contains(lower, "@import") {
			t.Errorf("static/style.css 引用了外部资源：%s", strings.TrimSpace(line))
		}
	}
}

// 登录页必须让未登录用户看到 4 步使用路径，且只有一个登录主按钮。
func TestLoginGateHasUsageSteps(t *testing.T) {
	text := mustRead(t, "static/index.html")
	for _, want := range []string{
		`id="gate-onboard-title"`, "3 分钟开始使用 Vault", `id="gate-help"`,
		"扫码登录", "设置或输入主密码", "在网页管理密码条目", "在终端或 AI 中使用",
		"lkv login", "lkv exec",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("登录页使用引导缺失 %q", want)
		}
	}
	if n := strings.Count(text, `id="login-btn"`); n != 1 {
		t.Errorf("登录主按钮必须只有一个，实际 %d 个", n)
	}
}

func TestPrismVaultThemeBrandAndTargets(t *testing.T) {
	html := mustRead(t, "static/index.html")
	css := mustRead(t, "static/style.css")
	for _, want := range []string{
		`href="./prism-generated/tokens.css"`, `data-product="vault"`,
		`class="brand-path"`, `class="brand-node"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("Vault HTML 缺少棱镜语义 %q", want)
		}
	}
	if strings.Count(html, `class="brand-node"`) != 3 {
		t.Error("Vault 品牌必须有三个路径节点")
	}
	for _, want := range []string{
		"var(--prism-canvas)", "var(--prism-surface)", "var(--prism-action)",
		"var(--prism-on-action)", "var(--prism-product-vault)", "var(--prism-product-vault-soft)",
		"outline: 3px solid var(--prism-focus)", "var(--prism-font-sans)",
		"summary { display: flex; align-items: center; min-height: 44px;", ".bottom-nav { display: none; }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("Vault CSS 缺少棱镜语义 %q", want)
		}
	}
	for _, old := range []string{
		"--paper:", "--primary:", "--serif:", "specs/042", "年轮", "夜林",
		"#f7f9f4", "#1b7f52", "min-height: 36px", "min-height: 40px", "min-height: 32px",
	} {
		if strings.Contains(css, old) {
			t.Errorf("Vault CSS 残留旧主题或小目标 %q", old)
		}
	}
}

func TestPrismVaultDynamicStatesAndSupportFocus(t *testing.T) {
	app := mustRead(t, "static/app.js")
	for _, want := range []string{"badge-ok", "badge-warn", "badge-danger", "renderPager", "renderLockedCard", "renderUnlockedCard"} {
		if !strings.Contains(app, want) {
			t.Errorf("动态状态缺失 %q", want)
		}
	}
	support := mustRead(t, "static/support-chat.js")
	for _, want := range []string{"const wasOpen", "else if (wasOpen) toggle.focus()", `role="dialog"`, "setAttribute('role', 'alert')"} {
		if !strings.Contains(support, want) {
			t.Errorf("咨询窗焦点或状态语义缺失 %q", want)
		}
	}
}

// 066：单屏首页、分组导航、主题切换与安全状态的页面契约。
func TestPrismVaultShellOverviewAndTheme(t *testing.T) {
	html := mustRead(t, "static/index.html")
	for _, want := range []string{
		`id="tab-home"`, `id="home-credential-list"`, `id="home-recent-list"`, `id="home-search"`,
		`id="home-device-fact"`, `id="home-anomaly"`, `id="home-lock-cta"`, `id="crumb-page"`,
		`class="secondary theme-toggle"`, `src="./theme.js`, `保险箱`, `安全`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("Vault HTML 缺少外壳/概览语义 %q", want)
		}
	}
	// 底部导航（064）：概览/条目/记录/AI/设备 5 项；桌面 6 项 + 底部 5 项 = 11 项
	if n := strings.Count(html, "data-tab="); n != 11 {
		t.Errorf("导航链接应有 11 处（桌面 6 + 底部 5），实际 %d 处", n)
	}
	if strings.Contains(html, `id="bn-changes"`) {
		t.Error("移动端底部导航不应再单独放「变更」，可从侧栏/抽屉进入")
	}
	// 主题切换脚本存在且本地存储键固定；app.js 仍不得使用本地存储（见 TestScriptNeverPersistsSecrets）
	theme := mustRead(t, "static/theme.js")
	for _, want := range []string{"prism-theme", "data-theme"} {
		if !strings.Contains(theme, want) {
			t.Errorf("theme.js 缺少 %q", want)
		}
	}
	// 概览必须是哈希路由的默认页
	app := mustRead(t, "static/app.js")
	if !strings.Contains(app, "return match && PAGES.includes(match[1]) ? match[1] : 'home';") {
		t.Error("哈希路由默认页必须是首页取用（home）")
	}
	for _, want := range []string{"loadHome", "renderHome", "renderHomeStatus"} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js 缺少概览逻辑 %q", want)
		}
	}
}

// 063：登录页必须 AI 优先，并给出三条可读的信任信号与安全中心入口。
func TestLoginGateAIFirstTrustSignals(t *testing.T) {
	html := mustRead(t, "static/index.html")
	for _, want := range []string{
		"AI 只调用，不读密码。", "AI 时代的密码保险箱", "/vault/security",
		"AI 只拿到「能用」", "服务器看不到密码内容", "可以自己验证",
		"lkv setup --agent pi --write",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("登录页 AI 优先叙事缺少 %q", want)
		}
	}
}

// 063：安全中心必须公开可读，覆盖数据流、可见/不可见、AI/LLM 边界、开源与威胁模型。
func TestSecurityCenterPage(t *testing.T) {
	html := mustRead(t, "static/security.html")
	for _, want := range []string{
		"服务器解不开", "AI 看不到", "你的设备", "Linkee 云端", "AI / 大模型",
		"服务器看得到", "服务器永远看不到", "vault_exec", "输出脱敏",
		"linkee-vault-core", "OPEN-SOURCE-READY.md", "威胁模型", "零知识不能防住",
		"服务器上的数据无法解密", "support@linkee.top",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("安全中心缺少 %q", want)
		}
	}
	for _, forbidden := range []string{"绝对安全", "100% 安全", "无法被攻破"} {
		if strings.Contains(html, forbidden) {
			t.Errorf("安全中心不得出现过度承诺 %q", forbidden)
		}
	}
	// 页面不得引用外部脚本/样式资源（Gitee 链接是普通超链接，不是资源）。
	for _, line := range strings.Split(html, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(line, "beian.miit.gov.cn") {
			continue
		}
		for _, attr := range []string{`src="http`, `srcset="http`} {
			if strings.Contains(lower, attr) {
				t.Errorf("security.html 引用了外部资源：%s", strings.TrimSpace(line))
			}
		}
	}
}

// 063：AI 接入页必须列出最小工具面，并明确没有 reveal/copy/export。
func TestAIAccessPageToolsAndAudit(t *testing.T) {
	html := mustRead(t, "static/index.html")
	for _, want := range []string{
		`id="tab-ai"`, "AI 接入", "vault_list", "vault_status", "vault_exec", "vault_generate", "vault_request",
		"没有 reveal / copy / export", `id="ai-audit-list"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("AI 接入页缺少 %q", want)
		}
	}
	app := mustRead(t, "static/app.js")
	for _, want := range []string{"loadAi", "renderAi", "action: 'exec'"} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js 缺少 AI 接入逻辑 %q", want)
		}
	}
}

// 064：安全中心不能把 CLI 的 lkv exec 写成「终端脱敏」示例，否则会打印明文。
func TestSecurityCenterVerificationCommandIsTruthful(t *testing.T) {
	text := mustRead(t, "static/security.html")
	for _, forbidden := range []string{
		"lkv exec demo -- sh -c 'echo $DEMO_PASSWORD'",
		"终端只看到 [REDACTED]",
	} {
		if strings.Contains(text, forbidden) {
			t.Errorf("安全中心不得出现会打印明文的命令：%q", forbidden)
		}
	}
	for _, want := range []string{
		"scripts/verify-mcp.sh",
		"CLI 终端本身不做脱敏",
		"vault_exec",
		`aria-label="四条安全承诺"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("安全中心缺少纠正后的验证语义 %q", want)
		}
	}
}

// 066：先写失败契约，防止用隐藏滚动条、手选页大小或长文档冒充单屏工作台。
func TestSingleViewportWorkspace066(t *testing.T) {
	html := mustRead(t, "static/index.html")
	for _, want := range []string{
		`id="home-credential-list"`, `id="home-recent-list"`, `id="home-search"`,
		`id="task-overlay"`, `id="unlock-overlay"`, `id="home-pager"`,
		`id="credential-page-size"`, `id="audit-page-size"`, `id="change-pager"`,
		`data-scroll-region=`, `role="tablist"`, `id="gate-guide-open"`,
	} {
		if !strings.Contains(html, want) { t.Errorf("066 单屏组件缺失 %q", want) }
	}
	for _, old := range []string{`id="chg-more"`, `<select id="credential-page-size"`, `<select id="audit-page-size"`} {
		if strings.Contains(html, old) { t.Errorf("066 不应保留旧交互 %q", old) }
	}
	if n := strings.Count(html, `id="master-password"`); n != 1 { t.Errorf("主密码输入必须唯一，实际 %d", n) }
	app := mustRead(t, "static/app.js")
	for _, want := range []string{"ResizeObserver", "visualViewport", "currentBefore", "beforeStack", "nextBefore", "credentialView", "openUnlock", "openItemDetail"} {
		if !strings.Contains(app, want) { t.Errorf("066 交互逻辑缺失 %q", want) }
	}
	if strings.Contains(app, "scrollIntoView") { t.Error("066 不得依赖文档滚动恢复上下文") }
	css := mustRead(t, "static/style.css")
	for _, want := range []string{"100dvh", "minmax(0, 1fr)", "data-scroll-region", "env(safe-area-inset-bottom)"} {
		if !strings.Contains(css, want) { t.Errorf("066 单屏 CSS 缺失 %q", want) }
	}
}

func TestSecurityCenterTabsAndEvidence066(t *testing.T) {
	html := mustRead(t, "static/security.html")
	for _, want := range []string{
		`role="tablist"`, `id="security-tab-boundary"`, `id="security-tab-ai"`,
		`id="security-tab-open-source"`, `id="security-tab-threat-model"`,
		`data-scroll-region="technical"`, `id="security-report"`,
		"AI 辅助安全审计报告（非第三方）", "浙ICP备2022005517号", "support@linkee.top",
	} {
		if !strings.Contains(html, want) { t.Errorf("066 安全中心缺失 %q", want) }
	}
	js := mustRead(t, "static/security.js")
	for _, want := range []string{"ArrowLeft", "ArrowRight", "Home", "End", "replaceState", "preventDefault"} {
		if !strings.Contains(js, want) { t.Errorf("066 安全中心键盘/深链逻辑缺失 %q", want) }
	}
}

// 064：信任体验改版的页面契约（防止选择器/导航/安全命令回退）。
func TestVaultTrustRedesign064(t *testing.T) {
	html := mustRead(t, "static/index.html")
	for _, want := range []string{
		`class="logged-out"`, `id="nav-security"`, `id="home-last-unlock"`,
		`<select id="audit-device">`, `class="btn" data-copy-target="ai-setup-code"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("064 页面契约缺少 %q", want)
		}
	}
	if strings.Contains(html, `id="bn-changes"`) {
		t.Error("064 要求移动底部导航 ≤5 项，不应包含 bn-changes")
	}
	css := mustRead(t, "static/style.css")
	for _, want := range []string{".btn.secondary", ".item-card", ".event-head", "repeat(5, 1fr)"} {
		if !strings.Contains(css, want) {
			t.Errorf("064 CSS 缺少 %q", want)
		}
	}
	app := mustRead(t, "static/app.js")
	for _, want := range []string{"loadAuditDeviceOptions", "document.body.classList.add('logged-out')", "home-last-unlock"} {
		if !strings.Contains(app, want) {
			t.Errorf("064 JS 缺少 %q", want)
		}
	}
	sec := mustRead(t, "static/security.html")
	for _, want := range []string{`aria-label="四条安全承诺"`, `class="trust-chip" href="#boundary"`, "CLI 终端本身不做脱敏"} {
		if !strings.Contains(sec, want) {
			t.Errorf("064 安全中心缺少 %q", want)
		}
	}
	if _, err := os.ReadFile("static/security.js"); err != nil {
		t.Errorf("064 安全中心复制脚本缺失: %v", err)
	}
}

// 071：棱镜 2.0 统一顶栏、主题桥接、暗色焦点锚点、命令面板与未定义变量防回归。
func TestVaultPrismV2Upgrade071(t *testing.T) {
	indexHTML := mustRead(t, "static/index.html")
	secHTML := mustRead(t, "static/security.html")
	themeJS := mustRead(t, "static/theme.js")
	appJS := mustRead(t, "static/app.js")
	secJS := mustRead(t, "static/security.js")
	styleCSS := mustRead(t, "static/style.css")
	tokensCSS := mustRead(t, "static/prism-generated/tokens.css")
	prism2CSS := mustRead(t, "static/prism-generated/prism2-ext.css")

	for _, want := range []string{
		`href="./prism-generated/prism2-ext.css"`,
		`class="app-switcher"`,
		`data-cmd-open`,
		`id="home-unlock-progress"`,
		`id="vault-cmd-overlay"`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Errorf("index.html 缺少棱镜 2.0 语义 %q", want)
		}
	}
	for _, want := range []string{
		`href="./prism-generated/prism2-ext.css"`,
		`class="app-switcher"`,
		`data-cmd-open`,
		`id="vault-cmd-overlay"`,
	} {
		if !strings.Contains(secHTML, want) {
			t.Errorf("security.html 缺少棱镜 2.0 语义 %q", want)
		}
	}
	for _, want := range []string{"linkee_theme", "prism-theme", "vault-cmd-overlay", "app-switcher"} {
		if !strings.Contains(themeJS, want) {
			t.Errorf("theme.js 缺少棱镜 2.0 桥接/外壳逻辑 %q", want)
		}
	}
	for _, want := range []string{"已复制 ✓", "home-unlock-progress", "dangerGuardTimer"} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js 缺少棱镜 2.0 交互增强 %q", want)
		}
	}
	if !strings.Contains(secJS, "已复制 ✓") {
		t.Error("security.js 缺少复制变形反馈")
	}
	// 回归防线：style.css 引用的所有 --prism-* 变量必须全部在 tokens.css / prism2-ext.css 中定义
	defRe := regexp.MustCompile(`(--prism-[a-z0-9-]+)\s*:`)
	useRe := regexp.MustCompile(`var\((--prism-[a-z0-9-]+)`)
	defined := map[string]bool{}
	for _, m := range defRe.FindAllStringSubmatch(tokensCSS+"\n"+prism2CSS, -1) {
		defined[m[1]] = true
	}
	for _, m := range useRe.FindAllStringSubmatch(styleCSS, -1) {
		if !defined[m[1]] {
			t.Errorf("style.css 引用了未定义的棱镜变量 %q", m[1])
		}
	}
	// 回归（2026-12-19 浏览器走查）：安全中心单屏锁定 overflow: hidden，360px 窄屏顶栏不换行且底部避开帮助悬浮球
	for _, want := range []string{
		".security-shell { width: 100%; height: 100vh; height: 100dvh; min-height: 0; overflow: hidden;",
		"body.logged-out .gate-bottom { padding-right: 54px; }",
		".gate-brand-lockup strong, .security-brand strong, .gate-nav-links a, .gate-nav-links button, .security-nav a, .security-nav button { white-space: nowrap; }",
	} {
		if !strings.Contains(styleCSS, want) {
			t.Errorf("style.css 缺少浏览器走查回归规则 %q", want)
		}
	}
}
