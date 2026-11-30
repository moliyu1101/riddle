"use client";

import * as React from "react";
import {
  Archive,
  Code2,
  Download,
  Eye,
  FileArchive,
  Play,
  Plus,
  Power,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Trash2,
  Upload,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  type ApkAuditResponse,
  type CustomToolItem,
  type FindingVerificationBundleResponse,
  type RiddleFinding,
  type RiddleTask,
  riddleApi,
} from "@/lib/riddle-api";

export default function P4WorkbenchPage() {
  const [tools, setTools] = React.useState<CustomToolItem[]>([]);
  const [tasks, setTasks] = React.useState<RiddleTask[]>([]);
  const [findings, setFindings] = React.useState<RiddleFinding[]>([]);

  // Custom Tool Form
  const [toolName, setToolName] = React.useState("");
  const [toolDesc, setToolDesc] = React.useState("");
  const [execKind, setExecKind] = React.useState<"http_template" | "command_template">("http_template");
  const [urlTpl, setUrlTpl] = React.useState("{{base_url}}/actuator/info");
  const [httpMethod, setHttpMethod] = React.useState("GET");
  const [cmdTpl, setCmdTpl] = React.useState("curl.exe -I -s {{target_url}}");
  const [testArgsJson, setTestArgsJson] = React.useState('{"base_url": "https://example.com"}');
  const [testResult, setTestResult] = React.useState<string>("");

  // APK Audit State
  const [apkFile, setApkFile] = React.useState<File | null>(null);
  const [apkTaskId, setApkTaskId] = React.useState("none");
  const [auditingApk, setAuditingApk] = React.useState(false);
  const [apkReport, setApkReport] = React.useState<ApkAuditResponse | null>(null);

  // Vision Inspector State
  const [visionFile, setVisionFile] = React.useState<File | null>(null);
  const [visionQuestion, setVisionQuestion] = React.useState(
    "请客观提取该页面截图中的可见导航菜单、API 路径线索、组件指纹或异常报错信息。",
  );
  const [inspectingVision, setInspectingVision] = React.useState(false);
  const [visionResult, setVisionResult] = React.useState<Record<string, unknown> | null>(null);

  // Task Archive & Deterministic Verification Script State
  const [selectedArchiveTaskId, setSelectedArchiveTaskId] = React.useState("");
  const [archiveZipFile, setArchiveZipFile] = React.useState<File | null>(null);
  const [importingArchive, setImportingArchive] = React.useState(false);
  const [selectedFindingId, setSelectedFindingId] = React.useState("");
  const [verifBundle, setVerifBundle] = React.useState<FindingVerificationBundleResponse | null>(null);

  const loadAll = React.useCallback(async () => {
    try {
      const [toolRes, taskList] = await Promise.all([
        riddleApi.listCustomTools(false),
        riddleApi.listTasks(),
      ]);
      setTools(toolRes.items ?? []);
      const safeTasks = taskList ?? [];
      setTasks(safeTasks);
      if (safeTasks.length > 0 && !selectedArchiveTaskId) {
        setSelectedArchiveTaskId(safeTasks[0].id);
      }
      const perTask = await Promise.allSettled(
        safeTasks.slice(0, 8).map((tk) => riddleApi.listTaskFindings(tk.id, { limit: 40 })),
      );
      const mergedFindings: RiddleFinding[] = [];
      for (const r of perTask) {
        if (r.status === "fulfilled") {
          const val = r.value;
          mergedFindings.push(...(Array.isArray(val) ? val : val.items ?? []));
        }
      }
      setFindings(mergedFindings);
      if (mergedFindings.length > 0 && !selectedFindingId) {
        setSelectedFindingId(mergedFindings[0].id);
      }
    } catch (err) {
      toast.error(`加载工作台数据失败：${err instanceof Error ? err.message : String(err)}`);
    }
  }, [selectedArchiveTaskId, selectedFindingId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveCustomTool = async () => {
    if (!toolName.trim() || !toolDesc.trim()) {
      toast.error("请填写工具标识名与功能描述");
      return;
    }
    try {
      const spec =
        execKind === "http_template"
          ? { method: httpMethod, url: urlTpl.trim() }
          : { command: cmdTpl.trim(), timeout: 20 };
      const res = await riddleApi.upsertCustomTool({
        name: toolName.trim(),
        description: toolDesc.trim(),
        exec_kind: execKind,
        template_spec: spec,
        enabled: true,
      });
      toast.success(`已保存并启用自定义工具 ${res.tool.llm_tool_name}`);
      setToolName("");
      setToolDesc("");
      await loadAll();
    } catch (err) {
      toast.error(`保存工具失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleRunCustomTool = async (tool: CustomToolItem) => {
    try {
      const argsObj = JSON.parse(testArgsJson || "{}") as Record<string, unknown>;
      const res = await riddleApi.executeCustomTool(tool.id, argsObj);
      setTestResult(JSON.stringify(res, null, 2));
      toast.success(`工具 ${tool.llm_tool_name} 执行完成`);
    } catch (err) {
      toast.error(`执行失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleAuditApk = async () => {
    if (!apkFile) {
      toast.error("请先选择本地 .apk 安装包文件");
      return;
    }
    setAuditingApk(true);
    try {
      const res = await riddleApi.uploadAndAuditApk(
        apkFile,
        apkTaskId === "none" ? "" : apkTaskId,
        true,
      );
      setApkReport(res);
      toast.success(
        `APK 静态审计完成：提取 URL ${res.discovered_urls.length} 条、路由 ${res.discovered_api_routes.length} 条（新入双图 ${res.asset_writeback?.total_new ?? 0} 项）`,
      );
    } catch (err) {
      toast.error(`APK 审计失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setAuditingApk(false);
    }
  };

  const handleVisionInspect = async () => {
    if (!visionFile) {
      toast.error("请选择需要分析的页面截图或架构图文件");
      return;
    }
    setInspectingVision(true);
    try {
      const res = await riddleApi.inspectUploadedVisionImage(visionFile, visionQuestion);
      setVisionResult(res);
      if (res.ok) toast.success("多模态视觉取证分析完成");
      else toast.error(res.error || "分析未完成");
    } catch (err) {
      toast.error(`视觉分析拦截或失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setInspectingVision(false);
    }
  };

  const handleExportTaskArchive = async () => {
    if (!selectedArchiveTaskId) {
      toast.error("请选择要导出的任务");
      return;
    }
    try {
      await riddleApi.exportTaskArchiveZip(selectedArchiveTaskId);
      toast.success("单任务独立证据归档包 (.zip) 已开始下载");
    } catch (err) {
      toast.error(`导出任务归档失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleImportTaskArchive = async () => {
    if (!archiveZipFile) {
      toast.error("请选择要恢复的任务归档 .zip 文件");
      return;
    }
    setImportingArchive(true);
    try {
      const res = await riddleApi.importTaskArchiveZip(archiveZipFile);
      toast.success(`归档已恢复为新任务「${res.task_name}」（ID: ${res.restored_task_id.slice(0, 8)}）`);
      await loadAll();
    } catch (err) {
      toast.error(`导入归档失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setImportingArchive(false);
    }
  };

  const handleLoadVerificationBundle = async () => {
    if (!selectedFindingId) {
      toast.error("请先选择一条漏洞记录");
      return;
    }
    try {
      const res = await riddleApi.getFindingVerificationBundle(selectedFindingId);
      setVerifBundle(res);
      toast.success(`已完成 ${res.deterministic_audit.strategy} 确定性复验并生成只读复核脚本`);
    } catch (err) {
      toast.error(`生成复核脚本失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleDownloadPythonScript = () => {
    if (!verifBundle) return;
    const blob = new Blob([verifBundle.bundle.python_script], { type: "text/x-python;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = verifBundle.bundle.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
  };

  return (
    <div className="flex min-h-full flex-col">
      <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b bg-background/95 px-4 py-3 backdrop-blur md:px-6">
        <div className="flex items-center gap-2.5">
          <SidebarTrigger />
          <div>
            <h1 className="flex items-center gap-2 text-base font-semibold">
              <Wrench className="size-4 text-primary" /> 零代码自定义工具 · APK 逆向审计 · 视觉取证 · 单任务归档
            </h1>
            <p className="text-xs text-muted-foreground">
              免改代码扩展 Worker 工具链、Android 客户端 API/密钥静态解包灌入双图、多模态截图分析与单任务证据包迁移
            </p>
          </div>
        </div>
        <Button size="sm" variant="outline" onClick={() => void loadAll()}>
          <RefreshCw className="mr-1.5 size-3.5" /> 刷新
        </Button>
      </header>

      <div className="flex-1 space-y-5 p-4 md:p-6">
        <Tabs defaultValue="custom_tools" className="space-y-4">
          <TabsList className="h-auto flex-wrap">
            <TabsTrigger value="custom_tools">
              <Code2 className="mr-1.5 size-3.5" /> 零代码自定义工具台 ({tools.length})
            </TabsTrigger>
            <TabsTrigger value="apk">
              <Smartphone className="mr-1.5 size-3.5" /> Android APK 静态逆向审计
            </TabsTrigger>
            <TabsTrigger value="vision">
              <Eye className="mr-1.5 size-3.5" /> 多模态视觉取证分析
            </TabsTrigger>
            <TabsTrigger value="archive_verify">
              <Archive className="mr-1.5 size-3.5" /> 单任务归档与只读复核脚本
            </TabsTrigger>
          </TabsList>

          {/* Tab 1: Zero-Code Custom Tools */}
          <TabsContent value="custom_tools" className="space-y-4">
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base">注册 / 更新自定义原生工具</CardTitle>
                  <CardDescription className="text-xs">
                    保存后自动生成 JSON Schema 并以 `custom_&lt;name&gt;` 实时注入所有挖掘 Worker，全程受 SSRF 与安全命令护栏保护。
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3 text-xs">
                  <div className="grid grid-cols-2 gap-2.5">
                    <div className="space-y-1">
                      <label className="text-muted-foreground">工具标识名（如 actuator_check）</label>
                      <Input
                        className="h-8 font-mono text-xs"
                        placeholder="actuator_check"
                        value={toolName}
                        onChange={(e) => setToolName(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-muted-foreground">执行模板类型</label>
                      <Select
                        value={execKind}
                        onValueChange={(v) => setExecKind(v as "http_template" | "command_template")}
                      >
                        <SelectTrigger className="h-8 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="http_template">HTTP 参数化请求模板</SelectItem>
                          <SelectItem value="command_template">命令行安全参数模板</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                  <div className="space-y-1">
                    <label className="text-muted-foreground">给大模型阅读的工具用途说明</label>
                    <Input
                      className="h-8 text-xs"
                      placeholder="探测目标 Spring Actuator info 与健康暴露元数据"
                      value={toolDesc}
                      onChange={(e) => setToolDesc(e.target.value)}
                    />
                  </div>
                  {execKind === "http_template" ? (
                    <div className="grid grid-cols-4 gap-2">
                      <div className="space-y-1">
                        <label className="text-muted-foreground">方法</label>
                        <Select value={httpMethod} onValueChange={setHttpMethod}>
                          <SelectTrigger className="h-8 text-xs">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="GET">GET</SelectItem>
                            <SelectItem value="HEAD">HEAD</SelectItem>
                            <SelectItem value="POST">POST</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className="col-span-3 space-y-1">
                        <label className="text-muted-foreground">URL 模板（使用 {"{{param}}"} 自动提取参数）</label>
                        <Input
                          className="h-8 font-mono text-xs"
                          value={urlTpl}
                          onChange={(e) => setUrlTpl(e.target.value)}
                        />
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-1">
                      <label className="text-muted-foreground">命令模板（所有 {"{{param}}"} 自动做元字符白名单过滤）</label>
                      <Input
                        className="h-8 font-mono text-xs"
                        value={cmdTpl}
                        onChange={(e) => setCmdTpl(e.target.value)}
                      />
                    </div>
                  )}
                  <Button size="sm" onClick={() => void handleSaveCustomTool()}>
                    <Plus className="mr-1.5 size-3.5" /> 保存并挂载至 Worker
                  </Button>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">在线实测参数与输出预览</CardTitle>
                  <CardDescription className="text-xs">输入 JSON 参数对象，在右侧列表点击「实测」即可实时验证返回结果</CardDescription>
                </CardHeader>
                <CardContent className="space-y-2.5 text-xs">
                  <Textarea
                    className="h-20 font-mono text-xs"
                    value={testArgsJson}
                    onChange={(e) => setTestArgsJson(e.target.value)}
                  />
                  {testResult ? (
                    <pre className="max-h-48 overflow-auto rounded border bg-muted/30 p-2.5 font-mono text-[11px]">
                      {testResult}
                    </pre>
                  ) : (
                    <div className="rounded border border-dashed py-8 text-center text-muted-foreground">
                      在下方工具列表点击「实测」查看真实执行输出
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>挂载函数名</TableHead>
                      <TableHead>类型</TableHead>
                      <TableHead>用途描述与模板</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {tools.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="h-20 text-center text-xs text-muted-foreground">
                          暂未注册自定义工具
                        </TableCell>
                      </TableRow>
                    ) : (
                      tools.map((t) => (
                        <TableRow key={t.id}>
                          <TableCell className="font-mono text-xs font-semibold">{t.llm_tool_name}</TableCell>
                          <TableCell>
                            <Badge variant="outline" className="font-mono text-[11px]">
                              {t.exec_kind}
                            </Badge>
                          </TableCell>
                          <TableCell className="max-w-[380px] text-xs">
                            <div>{t.description}</div>
                            <div className="truncate font-mono text-[11px] text-muted-foreground">
                              {JSON.stringify(t.template_spec)}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant={t.enabled ? "default" : "secondary"}>
                              {t.enabled ? "已启用" : "已停用"}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right space-x-1">
                            <Button size="sm" variant="ghost" onClick={() => void handleRunCustomTool(t)}>
                              <Play className="mr-1 size-3.5" /> 实测
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => void riddleApi.toggleCustomTool(t.id).then(() => loadAll())}
                            >
                              <Power className="size-3.5" />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => void riddleApi.deleteCustomTool(t.id).then(() => loadAll())}
                            >
                              <Trash2 className="size-3.5 text-destructive" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Tab 2: Android APK Static Reverse & Asset Auditor */}
          <TabsContent value="apk" className="space-y-4">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">上传 Android `.apk` 客户端静态解包与服务端 API 提取</CardTitle>
                <CardDescription className="text-xs">
                  内置纯 Python AXML 二进制清单解码器与 DEX 字符串常量池扫描器，自动识别导出组件/明文流量/SSL Pinning 并把后端 API 同步写入双图。
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap items-end gap-3 text-xs">
                <div className="space-y-1">
                  <label className="text-muted-foreground">选择本地 .apk 文件（≤ 120MB）</label>
                  <Input
                    type="file"
                    accept=".apk,.zip"
                    className="h-8 text-xs w-[280px]"
                    onChange={(e) => setApkFile(e.target.files?.[0] ?? null)}
                  />
                </div>
                <div className="space-y-1 min-w-[220px]">
                  <label className="text-muted-foreground">关联写入任务双图（可选）</label>
                  <Select value={apkTaskId} onValueChange={setApkTaskId}>
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">仅写入全局共享六类资产库</SelectItem>
                      {tasks.map((tk) => (
                        <SelectItem key={tk.id} value={tk.id}>
                          {tk.name} ({tk.id.slice(0, 6)})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <Button size="sm" onClick={() => void handleAuditApk()} disabled={auditingApk}>
                  <Upload className="mr-1.5 size-3.5" /> {auditingApk ? "正在解包审计…" : "上传并执行静态审计"}
                </Button>
              </CardContent>
            </Card>

            {apkReport ? (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 text-xs">
                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm">包结构、权限与客户端安全配置</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    <div>
                      <span className="text-muted-foreground">包名（Package）：</span>
                      <span className="font-mono font-semibold">{apkReport.package_name || "未声明"}</span>
                    </div>
                    <div>
                      <span className="text-muted-foreground">DEX 数量 / 写入双图新资产：</span>
                      <span className="font-mono">
                        {apkReport.dex_files_count} 个 DEX · 新增 {apkReport.asset_writeback?.total_new ?? 0} 项资产
                      </span>
                    </div>
                    <div>
                      <span className="text-muted-foreground">SSL Pinning / 请求签名特征：</span>
                      <span className="font-mono">
                        {[...apkReport.ssl_pinning_indicators, ...apkReport.request_signing_indicators].join(", ") || "未检测到明显绑定"}
                      </span>
                    </div>
                    {apkReport.manifest_risks.map((rk, idx) => (
                      <div key={idx} className="rounded border bg-muted/25 p-2">
                        <Badge variant="outline" className="mr-2">{rk.severity}</Badge>
                        {rk.detail}
                      </div>
                    ))}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm">
                      提取的服务端接口 ({apkReport.discovered_urls.length + apkReport.discovered_api_routes.length}) 与敏感泄露 ({apkReport.passive_secrets.length})
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="max-h-72 overflow-y-auto space-y-1.5 font-mono text-[11px]">
                    {apkReport.passive_secrets.map((sec, i) => (
                      <div key={`s-${i}`} className="rounded border border-destructive/40 bg-destructive/10 p-1.5">
                        [敏感凭据告警] {String(sec.label ?? sec.kind ?? "")}: {JSON.stringify(sec.masked_samples ?? [])}
                      </div>
                    ))}
                    {apkReport.discovered_urls.slice(0, 25).map((u) => (
                      <div key={u} className="truncate rounded bg-muted/25 px-2 py-1">{u}</div>
                    ))}
                    {apkReport.discovered_api_routes.slice(0, 30).map((rt) => (
                      <div key={rt} className="truncate rounded bg-muted/15 px-2 py-1">{rt}</div>
                    ))}
                  </CardContent>
                </Card>
              </div>
            ) : null}
          </TabsContent>

          {/* Tab 3: Multimodal Vision Evidence Inspector */}
          <TabsContent value="vision" className="space-y-4">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">页面截图与系统架构图多模态分析</CardTitle>
                <CardDescription className="text-xs">
                  用于分析后台界面模块、报错堆栈截图与业务拓扑图。合规提示：系统已内置硬性安全拦截，严禁用于识别或求解任何验证码/人机校验挑战。
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex flex-wrap gap-3 items-end">
                  <div className="space-y-1">
                    <label className="text-muted-foreground">选择截图文件（PNG / JPG / WebP ≤ 5MB）</label>
                    <Input
                      type="file"
                      accept="image/png,image/jpeg,image/webp,image/gif"
                      className="h-8 text-xs w-[280px]"
                      onChange={(e) => setVisionFile(e.target.files?.[0] ?? null)}
                    />
                  </div>
                  <Button size="sm" onClick={() => void handleVisionInspect()} disabled={inspectingVision}>
                    <Eye className="mr-1.5 size-3.5" /> {inspectingVision ? "多模态分析中…" : "执行视觉取证分析"}
                  </Button>
                </div>
                <Textarea
                  className="h-16 text-xs"
                  value={visionQuestion}
                  onChange={(e) => setVisionQuestion(e.target.value)}
                />
                {visionResult ? (
                  <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-lg border bg-muted/25 p-3 font-mono text-xs">
                    {JSON.stringify(visionResult, null, 2)}
                  </pre>
                ) : null}
              </CardContent>
            </Card>
          </TabsContent>

          {/* Tab 4: Portable Task Archive (.zip) & Read-Only Verification Script Generator */}
          <TabsContent value="archive_verify" className="space-y-4">
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 text-xs">
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <FileArchive className="size-4 text-primary" /> 单任务独立离线归档包（Export / Import `.zip`）
                  </CardTitle>
                  <CardDescription className="text-xs">
                    将单个任务的目标、意图队列、漏洞、双图节点、冷图 Digest、回归断言与实证流量完整导出为带 SHA-256 校验的 `.zip` 包，支持跨环境无冲突导入恢复。
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2 rounded-lg border p-3">
                    <div className="font-medium">导出指定任务归档包</div>
                    <div className="flex gap-2">
                      <Select value={selectedArchiveTaskId} onValueChange={setSelectedArchiveTaskId}>
                        <SelectTrigger className="h-8 text-xs flex-1">
                          <SelectValue placeholder="选择任务" />
                        </SelectTrigger>
                        <SelectContent>
                          {tasks.map((t) => (
                            <SelectItem key={t.id} value={t.id}>
                              {t.name} ({t.id.slice(0, 8)})
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <Button size="sm" onClick={() => void handleExportTaskArchive()}>
                        <Download className="mr-1.5 size-3.5" /> 导出 .zip
                      </Button>
                    </div>
                  </div>

                  <div className="space-y-2 rounded-lg border p-3">
                    <div className="font-medium">从 `.zip` 归档包原子恢复任务</div>
                    <div className="flex gap-2 items-center">
                      <Input
                        type="file"
                        accept=".zip"
                        className="h-8 text-xs flex-1"
                        onChange={(e) => setArchiveZipFile(e.target.files?.[0] ?? null)}
                      />
                      <Button size="sm" variant="secondary" onClick={() => void handleImportTaskArchive()} disabled={importingArchive}>
                        <Upload className="mr-1.5 size-3.5" /> 恢复归档
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <ShieldCheck className="size-4 text-primary" /> 确定性类别复验与只读复核脚本生成（`.py` / `curl`）
                  </CardTitle>
                  <CardDescription className="text-xs">
                    对已发现漏洞执行分类确定性语义复验，并一键导出零破坏性的独立 Python `httpx` 复核脚本。
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex gap-2">
                    <Select value={selectedFindingId} onValueChange={setSelectedFindingId}>
                      <SelectTrigger className="h-8 text-xs flex-1">
                        <SelectValue placeholder="选择漏洞记录" />
                      </SelectTrigger>
                      <SelectContent>
                        {findings.map((f) => (
                          <SelectItem key={f.id} value={f.id}>
                            [{f.severity_claimed}] {f.title.slice(0, 36)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Button size="sm" onClick={() => void handleLoadVerificationBundle()}>
                      生成复核包
                    </Button>
                  </div>

                  {verifBundle ? (
                    <div className="space-y-2 rounded-lg border bg-muted/20 p-3">
                      <div className="flex items-center justify-between">
                        <span className="font-medium">
                          复验策略：<code className="font-mono">{verifBundle.deterministic_audit.strategy}</code>
                        </span>
                        <Badge variant={verifBundle.deterministic_audit.verified ? "default" : "secondary"}>
                          {verifBundle.deterministic_audit.verified ? "确定性核验通过" : "需人工结合上下文确认"}
                        </Badge>
                      </div>
                      <div className="text-muted-foreground">{verifBundle.deterministic_audit.reason}</div>
                      <div className="flex justify-end">
                        <Button size="sm" variant="outline" onClick={handleDownloadPythonScript}>
                          <Download className="mr-1.5 size-3.5" /> 下载 {verifBundle.bundle.filename}
                        </Button>
                      </div>
                      <pre className="max-h-44 overflow-auto rounded border bg-background p-2 font-mono text-[11px]">
                        {verifBundle.bundle.python_script}
                      </pre>
                    </div>
                  ) : null}
                </CardContent>
              </Card>
            </div>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
