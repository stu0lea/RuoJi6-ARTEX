"use client";

import * as React from "react";

import {
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  InboxIcon,
  RadarIcon,
  RefreshCwIcon,
  ServerIcon,
  ShieldCheckIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  InteractshConnectionTestResult,
  InteractshDeployParams,
  InteractshDeployPayload,
  InteractshSSHTestResult,
  OOBInteraction,
  Settings,
} from "@/lib/types";

const DEFAULT_INTERACTSH_DEPLOY: InteractshDeployPayload = {
  ssh_host: "",
  ssh_port: 22,
  ssh_user: "",
  ssh_password: "",
  ssh_private_key: "",
  ssh_passphrase: "",
  host_key_fingerprint: "",
  domain: "",
  public_ip: "",
  token: "",
  remote_dir: "artex-interactsh",
  image: "",
  bind_ip: "0.0.0.0",
  skip_acme: false,
  https_port: 65443,
  http_port: 8090,
};

const DEFAULT_PER_TASK_TOKEN_LIMIT = 500;
const MAX_PER_TASK_TOKEN_LIMIT = 1000;

function fmtLogTime(ts: string) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function callbackHost(url: string) {
  const raw = (url || "").trim();
  if (!raw) return "-";
  try {
    return new URL(raw).hostname || "-";
  } catch {
    return raw.replace(/^https?:\/\//i, "").split(/[/?#]/)[0] || "-";
  }
}

type OOBScheme = "http" | "https";

function parseInteractshServer(server: string): { scheme: OOBScheme; host: string; port: number } {
  const raw = server.trim();
  if (!raw) return { scheme: "https", host: "", port: 443 };
  try {
    const u = new URL(raw);
    const scheme: OOBScheme = u.protocol === "http:" ? "http" : "https";
    return {
      scheme,
      host: u.hostname,
      port: u.port ? Number.parseInt(u.port, 10) : scheme === "https" ? 443 : 80,
    };
  } catch {
    return { scheme: "https", host: raw.replace(/^https?:\/\//i, ""), port: 443 };
  }
}

function buildInteractshServer(scheme: OOBScheme, host: string, port: number): string {
  const h = host
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/+$/, "");
  if (!h) return "";
  const p = port > 0 ? port : scheme === "https" ? 443 : 80;
  const defaultPort = scheme === "https" ? 443 : 80;
  return `${scheme}://${h}${p === defaultPort ? "" : `:${p}`}`;
}

export default function OOBPage() {
  const [activeTab, setActiveTab] = React.useState("interactions");
  const [oobEnabled, setOobEnabled] = React.useState(false);
  const [oobScheme, setOobScheme] = React.useState<OOBScheme>("https");
  const [oobHost, setOobHost] = React.useState("");
  const [oobHTTPSPort, setOobHTTPSPort] = React.useState(443);
  const [oobHTTPPort, setOobHTTPPort] = React.useState(0);
  const [oobMaxTokens, setOobMaxTokens] = React.useState(DEFAULT_PER_TASK_TOKEN_LIMIT);
  const [oobTokenSet, setOobTokenSet] = React.useState(false);
  const [oobTokenInput, setOobTokenInput] = React.useState("");
  const [savingOOB, setSavingOOB] = React.useState(false);
  const [testingOOB, setTestingOOB] = React.useState(false);
  const [oobTestResult, setOobTestResult] = React.useState<InteractshConnectionTestResult | null>(null);
  const oobServer = React.useMemo(
    () => buildInteractshServer(oobScheme, oobHost, oobHTTPSPort),
    [oobScheme, oobHost, oobHTTPSPort],
  );
  const [deployForm, setDeployForm] = React.useState<InteractshDeployPayload>({
    ...DEFAULT_INTERACTSH_DEPLOY,
  });
  const [deployParamsLoaded, setDeployParamsLoaded] = React.useState(false);
  const [sshAuthMode, setSSHAuthMode] = React.useState<"password" | "key">("password");
  const [testingDeploySSH, setTestingDeploySSH] = React.useState(false);
  const [deployingInteractsh, setDeployingInteractsh] = React.useState(false);
  const [deployTestResult, setDeployTestResult] = React.useState<InteractshSSHTestResult | null>(null);
  const [fingerprintConfirmed, setFingerprintConfirmed] = React.useState(false);
  const [deployLogs, setDeployLogs] = React.useState<string[]>([]);
  const [deployError, setDeployError] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);
  const [interactions, setInteractions] = React.useState<OOBInteraction[]>([]);
  const [loadingInteractions, setLoadingInteractions] = React.useState(false);
  const [interactionsLoaded, setInteractionsLoaded] = React.useState(false);

  const loadInteractions = React.useCallback(async () => {
    setLoadingInteractions(true);
    try {
      const data = await api.oobInteractions(200);
      setInteractions(data);
    } catch {
      /* keep the last snapshot; the next refresh retries */
    } finally {
      setLoadingInteractions(false);
      setInteractionsLoaded(true);
    }
  }, []);

  const oobDomain = React.useMemo(() => {
    const raw = oobServer.trim();
    if (!raw) return "";
    try {
      return new URL(raw.includes("://") ? raw : `https://${raw}`).hostname.toLowerCase();
    } catch {
      return "";
    }
  }, [oobServer]);

  React.useEffect(() => {
    void loadInteractions();
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void loadInteractions();
      }
    }, 10_000);
    return () => window.clearInterval(id);
  }, [loadInteractions]);

  React.useEffect(() => {
    setOobTestResult(null);
  }, [oobServer, oobHTTPPort, oobTokenInput]);

  const apply = React.useCallback((s: Settings) => {
    const control = parseInteractshServer(s.interactsh_server ?? "");
    setOobEnabled(!!s.interactsh_enabled);
    setOobScheme(control.scheme);
    setOobHost(control.host);
    setOobHTTPSPort(control.port);
    setOobHTTPPort(s.interactsh_http_port ?? 0);
    setOobMaxTokens(s.interactsh_max_tokens ?? DEFAULT_PER_TASK_TOKEN_LIMIT);
    setOobTokenSet(!!s.interactsh_token_set);
  }, []);

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [apply]);

  React.useEffect(() => {
    api
      .interactshDeployParams()
      .then((p) => {
        setDeployForm((prev) => ({
          ...prev,
          ssh_host: p.ssh_host,
          ssh_port: p.ssh_port || DEFAULT_INTERACTSH_DEPLOY.ssh_port,
          ssh_user: p.ssh_user,
          domain: p.domain,
          public_ip: p.public_ip,
          remote_dir: p.remote_dir || DEFAULT_INTERACTSH_DEPLOY.remote_dir,
          image: p.image,
          bind_ip: p.bind_ip || DEFAULT_INTERACTSH_DEPLOY.bind_ip,
          skip_acme: p.skip_acme,
          https_port: p.https_port || DEFAULT_INTERACTSH_DEPLOY.https_port,
          http_port: p.http_port || DEFAULT_INTERACTSH_DEPLOY.http_port,
        }));
        setSSHAuthMode(p.ssh_auth_mode === "key" ? "key" : "password");
        // Only enable autosave after a successful read; a failed load must not
        // overwrite the stored params with empty defaults.
        setDeployParamsLoaded(true);
      })
      .catch(() => undefined);
  }, []);

  // Persist the non-secret deploy fields as the user edits them. Credentials
  // (password / private key / passphrase) are intentionally not included.
  React.useEffect(() => {
    if (!deployParamsLoaded) return;
    const timer = window.setTimeout(() => {
      const params: InteractshDeployParams = {
        ssh_host: deployForm.ssh_host,
        ssh_port: deployForm.ssh_port || DEFAULT_INTERACTSH_DEPLOY.ssh_port,
        ssh_user: deployForm.ssh_user,
        ssh_auth_mode: sshAuthMode,
        domain: deployForm.domain,
        public_ip: deployForm.public_ip,
        remote_dir: deployForm.remote_dir || DEFAULT_INTERACTSH_DEPLOY.remote_dir,
        image: deployForm.image,
        bind_ip: deployForm.bind_ip || DEFAULT_INTERACTSH_DEPLOY.bind_ip,
        skip_acme: deployForm.skip_acme,
        https_port: deployForm.https_port || DEFAULT_INTERACTSH_DEPLOY.https_port,
        http_port: deployForm.http_port || DEFAULT_INTERACTSH_DEPLOY.http_port,
      };
      void api.saveInteractshDeployParams(params).catch(() => undefined);
    }, 700);
    return () => window.clearTimeout(timer);
  }, [
    deployParamsLoaded,
    deployForm.ssh_host,
    deployForm.ssh_port,
    deployForm.ssh_user,
    deployForm.domain,
    deployForm.public_ip,
    deployForm.remote_dir,
    deployForm.image,
    deployForm.bind_ip,
    deployForm.skip_acme,
    deployForm.https_port,
    deployForm.http_port,
    sshAuthMode,
  ]);

  const saveOOB = () => {
    if (!oobServer.trim()) {
      toast.error("请填写 interactsh 服务器地址");
      return;
    }
    if (!Number.isInteger(oobMaxTokens) || oobMaxTokens < 1 || oobMaxTokens > MAX_PER_TASK_TOKEN_LIMIT) {
      toast.error(`每任务子域名上限必须在 1-${MAX_PER_TASK_TOKEN_LIMIT} 之间`);
      return;
    }
    setSavingOOB(true);
    const patch: Partial<Settings> = {
      interactsh_server: oobServer.trim(),
      interactsh_http_port: oobHTTPPort,
      interactsh_max_tokens: oobMaxTokens,
    };
    if (oobTokenInput.trim() !== "") patch.interactsh_token = oobTokenInput;
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        setOobTokenInput("");
        toast.success("已保存带外回调配置");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingOOB(false));
  };

  const toggleOOB = (v: boolean) => {
    if (v && !oobServer.trim()) {
      toast.error("请先填写并保存 interactsh 服务器地址");
      return;
    }
    setOobEnabled(v);
    setSavingOOB(true);
    api
      .setSettings({ interactsh_enabled: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启带外回调，worker 可使用 OOB 工具" : "已关闭带外回调");
      })
      .catch((e) => {
        setOobEnabled(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSavingOOB(false));
  };

  const clearOOBToken = () => {
    setSavingOOB(true);
    api
      .setSettings({ interactsh_token: "" })
      .then((s) => {
        apply(s);
        setOobTokenInput("");
        toast.success("已清除 interactsh Token");
      })
      .catch((e) => toast.error(`清除失败：${(e as Error).message}`))
      .finally(() => setSavingOOB(false));
  };

  const runOOBTest = () => {
    setTestingOOB(true);
    setOobTestResult(null);
    api
      .testInteractsh({
        interactsh_server: oobServer.trim(),
        interactsh_token: oobTokenInput,
        interactsh_http_port: oobHTTPPort,
      })
      .then((r) => {
        setOobTestResult(r);
        if (r.ok) toast.success("所有端口测试通过");
        else toast.error(`端口测试未全部通过：${r.error || "未知错误"}`);
      })
      .catch((e) => toast.error(`连接失败：${(e as Error).message}`))
      .finally(() => setTestingOOB(false));
  };

  const invalidateDeployTrust = () => {
    setDeployTestResult(null);
    setFingerprintConfirmed(false);
    setDeployLogs([]);
    setDeployError("");
  };

  function updateDeployField<K extends keyof InteractshDeployPayload>(key: K, value: InteractshDeployPayload[K]) {
    setDeployForm((prev) => ({ ...prev, [key]: value }));
    if (
      key === "ssh_host" ||
      key === "ssh_port" ||
      key === "ssh_user" ||
      key === "ssh_password" ||
      key === "ssh_private_key" ||
      key === "ssh_passphrase"
    ) {
      invalidateDeployTrust();
    }
  }

  const changeSSHAuthMode = (mode: string) => {
    if (mode !== "password" && mode !== "key") return;
    setSSHAuthMode(mode);
    invalidateDeployTrust();
  };

  const deployPayload = (withFingerprint: boolean): InteractshDeployPayload => ({
    ...deployForm,
    ssh_host: deployForm.ssh_host.trim(),
    ssh_user: deployForm.ssh_user.trim(),
    ssh_password: sshAuthMode === "password" ? deployForm.ssh_password : "",
    ssh_private_key: sshAuthMode === "key" ? deployForm.ssh_private_key : "",
    ssh_passphrase: sshAuthMode === "key" ? deployForm.ssh_passphrase : "",
    ssh_auth_mode: sshAuthMode,
    host_key_fingerprint: withFingerprint && fingerprintConfirmed ? (deployTestResult?.host_key_fingerprint ?? "") : "",
    domain: deployForm.domain.trim(),
    public_ip: deployForm.public_ip.trim(),
    token: deployForm.token.trim(),
    remote_dir: deployForm.remote_dir.trim(),
    image: deployForm.image.trim(),
    bind_ip: deployForm.bind_ip.trim(),
    https_port: deployForm.https_port || DEFAULT_INTERACTSH_DEPLOY.https_port,
    http_port: deployForm.http_port || DEFAULT_INTERACTSH_DEPLOY.http_port,
  });

  const validateDeploySSH = () => {
    if (!deployForm.ssh_host.trim()) return "请填写 SSH 地址";
    if (!deployForm.ssh_user.trim()) return "请填写 SSH 用户名";
    if (sshAuthMode === "password" && !deployForm.ssh_password) return "请填写 SSH 密码";
    if (sshAuthMode === "key" && !deployForm.ssh_private_key.trim()) return "请粘贴 SSH 私钥";
    if (deployForm.ssh_private_key.length > 900 * 1024) return "私钥内容过大，请检查是否为有效私钥";
    return "";
  };

  const testDeploySSH = async () => {
    const invalid = validateDeploySSH();
    if (invalid) {
      toast.error(invalid);
      return;
    }
    setTestingDeploySSH(true);
    setDeployTestResult(null);
    setFingerprintConfirmed(false);
    setDeployLogs([]);
    setDeployError("");
    try {
      const result = await api.testInteractshSSH(deployPayload(false));
      setDeployTestResult(result);
      if (!result.ok) {
        setDeployError(result.error || "SSH 连接失败");
        toast.error(`SSH 连接失败：${result.error || "未知错误"}`);
      } else if (!result.docker_ready) {
        toast.error(result.docker_error || "SSH 连接成功，但远程 Docker Compose 未就绪");
      } else {
        toast.success("SSH 连接成功，Docker Compose 已就绪");
      }
    } catch (e) {
      const message = (e as Error).message;
      setDeployError(message);
      toast.error(`SSH 连接失败：${message}`);
    } finally {
      setTestingDeploySSH(false);
    }
  };

  const deployInteractshServer = async () => {
    const invalid = validateDeploySSH();
    if (invalid) {
      toast.error(invalid);
      return;
    }
    if (!deployTestResult?.ok || !deployTestResult.host_key_fingerprint || !fingerprintConfirmed) {
      toast.error("请先测试 SSH，并核对、确认服务器主机指纹");
      return;
    }
    if (!deployTestResult.docker_ready) {
      toast.error(deployTestResult.docker_error || "远程 Docker Compose 未就绪");
      return;
    }
    if (!deployForm.domain.trim() || !deployForm.public_ip.trim()) {
      toast.error("请填写 OAST 域名和服务器公网 IP");
      return;
    }
    const target = `${deployForm.ssh_user.trim()}@${deployForm.ssh_host.trim()}:${deployForm.ssh_port || 22}`;
    const approved = window.confirm(
      `将在 ${target} 上部署 Interactsh。\n\n` +
        `域名：${deployForm.domain.trim()}\n` +
        `公网 IP：${deployForm.public_ip.trim()}\n` +
        `远程目录：${deployForm.remote_dir.trim() || "artex-interactsh"}\n\n` +
        `服务器需已放行 TCP/UDP 53、TCP ${deployForm.http_port || 8090}、TCP ${deployForm.https_port || 443}，` +
        "且域名 NS 已委派到该服务器。确认继续？",
    );
    if (!approved) return;

    setDeployingInteractsh(true);
    setDeployLogs([]);
    setDeployError("");
    try {
      const result = await api.deployInteractsh(deployPayload(true));
      setDeployLogs(result.logs ?? []);
      if (!result.ok) {
        setDeployError(result.error || "部署失败");
        toast.error(`部署失败：${result.error || "未知错误"}`);
        return;
      }

      const serverURL = result.server_url || "";
      const token = result.token || "";
      const control = parseInteractshServer(serverURL);
      setOobScheme(control.scheme);
      setOobHost(control.host);
      setOobHTTPSPort(control.port);
      setOobHTTPPort(result.http_port ?? (deployForm.http_port || DEFAULT_INTERACTSH_DEPLOY.http_port));
      setOobTokenInput(token);
      setDeployForm((prev) => ({
        ...prev,
        token,
        ssh_password: "",
        ssh_private_key: "",
        ssh_passphrase: "",
      }));
      setDeployTestResult(null);
      setFingerprintConfirmed(false);
      try {
        const saved = await api.setSettings({
          interactsh_server: serverURL,
          interactsh_token: token,
          interactsh_http_port: deployForm.http_port || DEFAULT_INTERACTSH_DEPLOY.http_port,
        });
        apply(saved);
        setOobTokenInput("");
        toast.success("Interactsh 已部署，OAST 配置已保存");
      } catch (e) {
        setOobTokenSet(!!token);
        toast.error(`容器已部署，但 OAST 配置保存失败：${(e as Error).message}`);
      }
    } catch (e) {
      const message = (e as Error).message;
      setDeployError(message);
      toast.error(`部署失败：${message}`);
    } finally {
      setDeployingInteractsh(false);
    }
  };

  const copyHostFingerprint = async () => {
    const fingerprint = deployTestResult?.host_key_fingerprint;
    if (!fingerprint) return;
    try {
      await navigator.clipboard.writeText(fingerprint);
      toast.success("主机指纹已复制");
    } catch {
      toast.error("复制失败，请手动选择指纹");
    }
  };

  const deployReady =
    !!deployTestResult?.ok && !!deployTestResult.docker_ready && fingerprintConfirmed && !deployingInteractsh;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">反连服务</h1>
        <p className="text-muted-foreground text-sm">Interactsh 带外回调与一键部署</p>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="interactions">
            <InboxIcon className="size-4" />
            反连记录
          </TabsTrigger>
          <TabsTrigger value="oob">
            <RadarIcon className="size-4" />
            客户端配置
          </TabsTrigger>
          <TabsTrigger value="deploy">
            <ServerIcon className="size-4" />
            服务端部署
          </TabsTrigger>
        </TabsList>

        <TabsContent value="oob" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <RadarIcon className="size-4" />
                带外回调（OAST）
              </CardTitle>
              <CardDescription>
                开启后，执行者可使用 <b>oob_generate</b> / <b>oob_poll</b> 验证盲 SSRF、XXE、命令注入等无回显漏洞。
                需要先部署 <b>interactsh</b> 服务端；服务器需能被目标访问，回调域名需解析到该服务器。
                默认不依赖公共服务，Token 按服务端是否启用认证选填。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="interactsh-enabled" className="text-sm font-normal text-muted-foreground">
                  {oobEnabled ? "已开启 · worker 可生成并查询回调" : "已关闭 · Agent 看不到 OOB 工具"}
                </Label>
                <Switch
                  id="interactsh-enabled"
                  checked={oobEnabled}
                  disabled={!loaded || savingOOB}
                  onCheckedChange={toggleOOB}
                />
              </div>
              <Label htmlFor="interactsh-host" className="text-sm font-normal text-muted-foreground">
                服务端地址
              </Label>
              <Input
                id="interactsh-host"
                autoComplete="off"
                placeholder="oast.example.com"
                value={oobHost}
                disabled={!loaded || savingOOB}
                onChange={(e) => setOobHost(e.target.value.replace(/^https?:\/\//i, ""))}
              />
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="flex min-w-0 flex-col gap-1.5">
                  <Label htmlFor="interactsh-https-port" className="text-sm font-normal text-muted-foreground">
                    HTTPS 端口
                  </Label>
                  <Input
                    id="interactsh-https-port"
                    type="number"
                    inputMode="numeric"
                    min={1}
                    max={65535}
                    autoComplete="off"
                    placeholder="443"
                    value={oobHTTPSPort || ""}
                    disabled={!loaded || savingOOB}
                    onChange={(e) => setOobHTTPSPort(Number.parseInt(e.target.value, 10) || 0)}
                  />
                </div>
                <div className="flex min-w-0 flex-col gap-1.5">
                  <Label htmlFor="interactsh-http-port" className="text-sm font-normal text-muted-foreground">
                    HTTP 端口
                  </Label>
                  <Input
                    id="interactsh-http-port"
                    type="number"
                    inputMode="numeric"
                    min={0}
                    max={65535}
                    autoComplete="off"
                    placeholder="80"
                    value={oobHTTPPort || ""}
                    disabled={!loaded || savingOOB}
                    onChange={(e) => setOobHTTPPort(Number.parseInt(e.target.value, 10) || 0)}
                  />
                </div>
                <div className="flex min-w-0 flex-col gap-1.5">
                  <Label htmlFor="interactsh-max-tokens" className="text-sm font-normal text-muted-foreground">
                    每任务子域名上限
                  </Label>
                  <Input
                    id="interactsh-max-tokens"
                    type="number"
                    inputMode="numeric"
                    min={1}
                    max={MAX_PER_TASK_TOKEN_LIMIT}
                    autoComplete="off"
                    placeholder={String(DEFAULT_PER_TASK_TOKEN_LIMIT)}
                    value={oobMaxTokens || ""}
                    disabled={!loaded || savingOOB}
                    onChange={(e) => setOobMaxTokens(Number.parseInt(e.target.value, 10) || 0)}
                  />
                </div>
              </div>
              <Label htmlFor="interactsh-token" className="text-sm font-normal text-muted-foreground">
                Token
                {oobTokenSet && <span className="ml-2 text-xs text-emerald-500">已配置</span>}
              </Label>
              <Input
                id="interactsh-token"
                type="password"
                autoComplete="off"
                placeholder={oobTokenSet ? "已配置（留空则不变）" : "服务端未启用认证时留空"}
                value={oobTokenInput}
                disabled={!loaded || savingOOB}
                onChange={(e) => setOobTokenInput(e.target.value)}
              />
              <div className="flex items-center gap-2">
                <Button type="button" onClick={saveOOB} disabled={!loaded || savingOOB || !oobServer.trim()}>
                  保存
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runOOBTest}
                  disabled={!loaded || testingOOB || !oobServer.trim()}
                >
                  {testingOOB ? "测试中…" : "测试全部端口"}
                </Button>
                {oobTokenSet && (
                  <Button type="button" variant="ghost" onClick={clearOOBToken} disabled={!loaded || savingOOB}>
                    <Trash2Icon className="size-4" />
                    清除 Token
                  </Button>
                )}
              </div>
              {oobTestResult && (
                <div className="bg-muted/30 flex flex-col gap-2.5 rounded-md border p-3">
                  {oobTestResult.checks?.length ? (
                    oobTestResult.checks.map((check) => (
                      <div
                        key={`${check.name}-${check.protocol}-${check.port}`}
                        className="flex min-w-0 items-start gap-2"
                      >
                        {check.ok ? (
                          <CheckIcon className="mt-0.5 size-4 shrink-0 text-emerald-600" />
                        ) : (
                          <XIcon className="text-destructive mt-0.5 size-4 shrink-0" />
                        )}
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                            <span className="text-sm font-medium">{check.name}</span>
                            <span className="text-muted-foreground font-mono text-[11px]">
                              {check.protocol.toUpperCase()} {check.port}
                            </span>
                          </div>
                          <p className="text-muted-foreground mt-0.5 text-xs break-words">{check.detail}</p>
                        </div>
                      </div>
                    ))
                  ) : (
                    <p className="text-destructive text-sm break-words">{oobTestResult.error || "连接测试失败"}</p>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="deploy" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ServerIcon className="size-4" />
                OAST 服务端部署
              </CardTitle>
              <CardDescription>
                通过 SSH 上传固定的 Compose 配置并启动 Interactsh。凭据仅用于本次请求，不写入数据库或日志；
                地址、端口、认证方式与域名等参数会自动保存。建议使用专用部署账号；域名需先委派 NS，并放行 TCP/UDP 53
                及下方填写的 HTTP/HTTPS 端口。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_7rem]">
                <div className="flex min-w-0 flex-col gap-1.5">
                  <Label htmlFor="deploy-ssh-host" className="text-sm font-normal text-muted-foreground">
                    SSH 地址
                  </Label>
                  <Input
                    id="deploy-ssh-host"
                    autoComplete="off"
                    placeholder="203.0.113.10"
                    value={deployForm.ssh_host}
                    disabled={deployingInteractsh}
                    onChange={(e) => updateDeployField("ssh_host", e.target.value)}
                  />
                </div>
                <div className="flex min-w-0 flex-col gap-1.5">
                  <Label htmlFor="deploy-ssh-port" className="text-sm font-normal text-muted-foreground">
                    端口
                  </Label>
                  <Input
                    id="deploy-ssh-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={deployForm.ssh_port}
                    disabled={deployingInteractsh}
                    onChange={(e) => updateDeployField("ssh_port", Number(e.target.value))}
                  />
                </div>
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="deploy-ssh-user" className="text-sm font-normal text-muted-foreground">
                  用户名
                </Label>
                <Input
                  id="deploy-ssh-user"
                  autoComplete="off"
                  placeholder="artex-deploy"
                  value={deployForm.ssh_user}
                  disabled={deployingInteractsh}
                  onChange={(e) => updateDeployField("ssh_user", e.target.value)}
                />
              </div>

              <div className="flex flex-col gap-2">
                <Label className="text-sm font-normal text-muted-foreground">认证方式</Label>
                <Tabs value={sshAuthMode} onValueChange={changeSSHAuthMode}>
                  <TabsList className="grid w-full grid-cols-2">
                    <TabsTrigger value="password" disabled={deployingInteractsh}>
                      密码
                    </TabsTrigger>
                    <TabsTrigger value="key" disabled={deployingInteractsh}>
                      私钥
                    </TabsTrigger>
                  </TabsList>
                </Tabs>
                {sshAuthMode === "password" ? (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="deploy-ssh-password" className="text-sm font-normal text-muted-foreground">
                      SSH 密码
                    </Label>
                    <Input
                      id="deploy-ssh-password"
                      type="password"
                      autoComplete="off"
                      value={deployForm.ssh_password}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("ssh_password", e.target.value)}
                    />
                  </div>
                ) : (
                  <>
                    <Label htmlFor="deploy-ssh-key" className="text-sm font-normal text-muted-foreground">
                      私钥
                    </Label>
                    <Textarea
                      id="deploy-ssh-key"
                      className="min-h-32 font-mono text-xs"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                      value={deployForm.ssh_private_key}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("ssh_private_key", e.target.value)}
                    />
                    <Label htmlFor="deploy-ssh-passphrase" className="text-sm font-normal text-muted-foreground">
                      私钥口令（可选）
                    </Label>
                    <Input
                      id="deploy-ssh-passphrase"
                      type="password"
                      autoComplete="off"
                      value={deployForm.ssh_passphrase}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("ssh_passphrase", e.target.value)}
                    />
                  </>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={testDeploySSH}
                  disabled={testingDeploySSH || deployingInteractsh || !loaded}
                >
                  <ShieldCheckIcon className="size-4" />
                  {testingDeploySSH ? "测试中…" : "测试 SSH"}
                </Button>
                <span className="text-muted-foreground text-xs">测试会检查 Docker Compose 并返回主机指纹。</span>
              </div>

              {deployTestResult && (
                <div className="bg-muted/30 flex flex-col gap-3 rounded-md border p-3">
                  {deployTestResult.ok ? (
                    <>
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-sm font-medium">SSH 连接成功</span>
                        <span
                          className={`text-xs ${deployTestResult.docker_ready ? "text-emerald-600" : "text-destructive"}`}
                        >
                          {deployTestResult.docker_ready
                            ? `Docker ${deployTestResult.docker_version || ""} · ${deployTestResult.compose || ""}`
                            : "Docker Compose 未就绪"}
                        </span>
                      </div>
                      {deployTestResult.docker_error && (
                        <p className="text-destructive text-xs break-words">{deployTestResult.docker_error}</p>
                      )}
                      {deployTestResult.host_key_fingerprint && (
                        <>
                          <div className="flex min-w-0 items-center gap-2">
                            <span className="text-muted-foreground shrink-0 text-xs">主机指纹</span>
                            <code className="bg-background/70 min-w-0 flex-1 overflow-x-auto rounded px-2 py-1 font-mono text-xs">
                              {deployTestResult.host_key_fingerprint}
                            </code>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              title="复制主机指纹"
                              aria-label="复制主机指纹"
                              onClick={copyHostFingerprint}
                            >
                              <CopyIcon className="size-4" />
                            </Button>
                          </div>
                          <div className="flex items-start justify-between gap-4 border-t pt-3">
                            <div className="min-w-0">
                              <Label
                                htmlFor="deploy-fingerprint-confirmed"
                                className="text-sm font-normal text-muted-foreground"
                              >
                                已通过服务器控制台或 ssh-keygen 核对指纹
                              </Label>
                              <p className="text-muted-foreground mt-1 text-xs">
                                指纹变化时重新测试；未确认前不会发起部署。
                              </p>
                            </div>
                            <Switch
                              id="deploy-fingerprint-confirmed"
                              checked={fingerprintConfirmed}
                              disabled={!deployTestResult.docker_ready || deployingInteractsh}
                              onCheckedChange={setFingerprintConfirmed}
                            />
                          </div>
                        </>
                      )}
                    </>
                  ) : (
                    <p className="text-destructive text-sm break-words">{deployTestResult.error || "SSH 连接失败"}</p>
                  )}
                </div>
              )}

              <div className="flex flex-col gap-3 border-t pt-4">
                <div>
                  <p className="text-sm font-medium">部署参数</p>
                  <p className="text-muted-foreground text-xs">
                    域名必须已委派到该服务器；Token 留空时自动生成并保存。
                  </p>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <Label htmlFor="deploy-domain" className="text-sm font-normal text-muted-foreground">
                      OAST 域名
                    </Label>
                    <Input
                      id="deploy-domain"
                      autoComplete="off"
                      placeholder="oast.example.com"
                      value={deployForm.domain}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("domain", e.target.value)}
                    />
                  </div>
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <Label htmlFor="deploy-public-ip" className="text-sm font-normal text-muted-foreground">
                      服务器公网 IP
                    </Label>
                    <Input
                      id="deploy-public-ip"
                      autoComplete="off"
                      placeholder="203.0.113.10"
                      value={deployForm.public_ip}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("public_ip", e.target.value)}
                    />
                  </div>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="deploy-token" className="text-sm font-normal text-muted-foreground">
                    Token
                  </Label>
                  <Input
                    id="deploy-token"
                    type="password"
                    autoComplete="off"
                    placeholder="留空自动生成"
                    value={deployForm.token}
                    disabled={deployingInteractsh}
                    onChange={(e) => updateDeployField("token", e.target.value)}
                  />
                </div>
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <Label htmlFor="deploy-remote-dir" className="text-sm font-normal text-muted-foreground">
                      远程目录
                    </Label>
                    <Input
                      id="deploy-remote-dir"
                      autoComplete="off"
                      placeholder="artex-interactsh"
                      value={deployForm.remote_dir}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("remote_dir", e.target.value)}
                    />
                  </div>
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <Label htmlFor="deploy-bind-ip" className="text-sm font-normal text-muted-foreground">
                      绑定 IP
                    </Label>
                    <Input
                      id="deploy-bind-ip"
                      autoComplete="off"
                      placeholder="0.0.0.0"
                      value={deployForm.bind_ip}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("bind_ip", e.target.value)}
                    />
                  </div>
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <Label htmlFor="deploy-https-port" className="text-sm font-normal text-muted-foreground">
                      HTTPS 端口
                    </Label>
                    <Input
                      id="deploy-https-port"
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={65535}
                      autoComplete="off"
                      placeholder="65443"
                      value={deployForm.https_port || ""}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("https_port", Number.parseInt(e.target.value, 10) || 0)}
                    />
                  </div>
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <Label htmlFor="deploy-http-port" className="text-sm font-normal text-muted-foreground">
                      HTTP 端口
                    </Label>
                    <Input
                      id="deploy-http-port"
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={65535}
                      autoComplete="off"
                      placeholder="8090"
                      value={deployForm.http_port || ""}
                      disabled={deployingInteractsh}
                      onChange={(e) => updateDeployField("http_port", Number.parseInt(e.target.value, 10) || 0)}
                    />
                  </div>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="deploy-image" className="text-sm font-normal text-muted-foreground">
                    镜像
                  </Label>
                  <Input
                    id="deploy-image"
                    autoComplete="off"
                    placeholder="留空使用 projectdiscovery/interactsh-server:v1.4.1"
                    value={deployForm.image}
                    disabled={deployingInteractsh}
                    onChange={(e) => updateDeployField("image", e.target.value)}
                  />
                </div>
                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <Label htmlFor="deploy-skip-acme" className="text-sm font-normal text-muted-foreground">
                      跳过 ACME
                    </Label>
                    <p className="text-muted-foreground text-xs">
                      域名未委派 NS 或 53 端口不可达时开启；Interactsh 走 DNS-01，不依赖 80/443。
                    </p>
                  </div>
                  <Switch
                    id="deploy-skip-acme"
                    checked={deployForm.skip_acme}
                    disabled={deployingInteractsh}
                    onCheckedChange={(value) => updateDeployField("skip_acme", value)}
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 border-t pt-4">
                <Button type="button" onClick={deployInteractshServer} disabled={!deployReady || !loaded}>
                  <ServerIcon className="size-4" />
                  {deployingInteractsh ? "部署中…" : "部署 Interactsh"}
                </Button>
                {!deployReady && <span className="text-muted-foreground text-xs">测试 SSH 并确认指纹后可部署。</span>}
              </div>

              {deployError && <p className="text-destructive text-sm break-words">{deployError}</p>}
              {deployLogs.length > 0 && (
                <div className="flex flex-col gap-1.5">
                  <Label className="text-sm font-normal text-muted-foreground">部署日志</Label>
                  <pre className="bg-muted/40 max-h-64 overflow-auto rounded-md border p-3 font-mono text-xs whitespace-pre-wrap break-words">
                    {deployLogs.join("\n\n")}
                  </pre>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="interactions" className="mt-4 flex flex-col gap-4 md:gap-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <InboxIcon className="size-4" />
                反连记录
              </CardTitle>
              <CardDescription>
                目标实际触发的 DNS / HTTP / SMTP 回调；客户端运行日志请在系统日志中查看。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="icon-sm"
                  variant="outline"
                  title="刷新反连记录"
                  aria-label="刷新反连记录"
                  onClick={() => void loadInteractions()}
                  disabled={loadingInteractions}
                >
                  <RefreshCwIcon className={loadingInteractions ? "size-4 animate-spin" : "size-4"} />
                </Button>
                <span className="text-muted-foreground text-xs">{interactions.length} 条</span>
                <span className="text-muted-foreground ml-auto text-xs">每 10 秒自动刷新</span>
              </div>
              <div className="bg-muted/20 max-h-96 overflow-auto rounded-md border">
                {interactions.length === 0 ? (
                  <p className="text-muted-foreground py-8 text-center text-sm">
                    {interactionsLoaded ? "暂无反连记录。" : "加载中…"}
                  </p>
                ) : (
                  <div className="min-w-[58rem]">
                    <div className="text-muted-foreground bg-muted/60 sticky top-0 z-10 grid grid-cols-[1rem_6.5rem_4.5rem_4rem_minmax(0,2.3fr)_minmax(0,1.8fr)_minmax(0,1fr)] items-center gap-x-3 border-b px-3 py-2 text-[11px] font-medium backdrop-blur">
                      <span />
                      <span>时间</span>
                      <span>任务</span>
                      <span>协议</span>
                      <span>域名</span>
                      <span>请求</span>
                      <span>备注</span>
                    </div>
                    {interactions.map((it) => {
                      const host = it.full_id || callbackHost(it.url);
                      const fullHost =
                        host && oobDomain && !host.toLowerCase().endsWith(oobDomain)
                          ? `${host}.${oobDomain}`
                          : host;
                      const overHTTP = it.protocol === "http" || it.protocol === "https";
                      const request =
                        [it.method, it.path, it.query ? `?${it.query}` : ""].filter(Boolean).join(" ") || "-";
                      return (
                        <details key={it.id} className="group border-b last:border-b-0">
                          <summary className="hover:bg-muted/40 cursor-pointer list-none px-3 py-2.5">
                            <div className="grid grid-cols-[1rem_6.5rem_4.5rem_4rem_minmax(0,2.3fr)_minmax(0,1.8fr)_minmax(0,1fr)] items-center gap-x-3 text-xs">
                              <ChevronDownIcon className="text-muted-foreground size-4 shrink-0 transition-transform group-open:rotate-180" />
                              <span className="text-muted-foreground shrink-0 tabular-nums">
                                {fmtLogTime(it.occurred_at || it.created_at)}
                              </span>
                              <span className="shrink-0 font-medium">任务 #{it.task_id}</span>
                              <span className="w-fit rounded border px-1.5 py-0.5 font-mono text-[11px] uppercase">
                                {it.protocol || "unknown"}
                              </span>
                              <span className="min-w-0 break-all font-mono text-[11px]" title={fullHost}>
                                {fullHost}
                              </span>
                              <span className="text-muted-foreground min-w-0 truncate" title={request}>
                                {request}
                              </span>
                              <span className="text-muted-foreground min-w-0 truncate" title={it.note || ""}>
                                {it.note || "-"}
                              </span>
                            </div>
                          </summary>
                          <div className="bg-background/60 border-t px-3 py-3 text-xs">
                            <div className="grid gap-x-6 gap-y-2 sm:grid-cols-2">
                              <div className="flex min-w-0 gap-2">
                                <span className="text-muted-foreground w-14 shrink-0">任务</span>
                                <span className="font-medium">#{it.task_id}</span>
                              </div>
                              <div className="flex min-w-0 gap-2">
                                <span className="text-muted-foreground w-14 shrink-0">用途备注</span>
                                <span className="min-w-0 break-words">{it.note || "-"}</span>
                              </div>
                              <div className="flex min-w-0 gap-2">
                                <span className="text-muted-foreground w-14 shrink-0">来源</span>
                                <code className="min-w-0 break-all font-mono">{it.remote_address || "-"}</code>
                              </div>
                              <div className="flex min-w-0 gap-2">
                                <span className="text-muted-foreground w-14 shrink-0">
                                  {overHTTP ? "回调地址" : "回调域名"}
                                </span>
                                <code className="min-w-0 break-all font-mono">
                                  {overHTTP ? it.url || "-" : fullHost}
                                </code>
                              </div>
                            </div>
                            {!overHTTP && (
                              <p className="text-muted-foreground mt-2 text-[11px]">
                                DNS/SMTP 回调只使用域名，不携带协议和端口。
                              </p>
                            )}
                            <div className="mt-3 grid gap-3">
                              <div className="min-w-0">
                                <p className="text-muted-foreground mb-1">请求头</p>
                                <pre className="max-h-40 overflow-auto rounded bg-muted/40 p-2 font-mono whitespace-pre-wrap break-words">
                                  {Object.keys(it.headers).length > 0 ? JSON.stringify(it.headers, null, 2) : "无"}
                                </pre>
                              </div>
                              <div className="min-w-0">
                                <p className="text-muted-foreground mb-1">请求内容</p>
                                <pre className="max-h-48 overflow-auto rounded bg-muted/40 p-2 font-mono whitespace-pre-wrap break-words">
                                  {it.body || "无"}
                                </pre>
                              </div>
                            </div>
                          </div>
                        </details>
                      );
                    })}
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
