"use client";

import { useEffect } from "react";

import { auth } from "@/lib/auth";

// 根路径没有独立页面，只做一次分流：已登录进任务列表，未登录进登录页。
// 这里刻意不用服务端 redirect("/function/tasks")：静态导出（NEXT_EXPORT=1）下
// build 时 redirect() 会抛 NEXT_REDIRECT，Next 把整个 index.html 输出成
// <html id="__next_error__"> 错误页（实测部署后首页就是错误页）。
// 分流放到客户端后，静态导出的 index.html 是正常空页，hydration 后立即跳转。
export default function Home() {
  useEffect(() => {
    window.location.replace(auth.getToken() ? "/function/tasks" : "/login");
  }, []);

  return null;
}