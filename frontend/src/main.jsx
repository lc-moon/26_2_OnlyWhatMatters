import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
// 글꼴은 서버에 함께 올린다(보안 정책상 외부 글꼴 서버를 쓰지 않음). 쓰는 글자 범위만 나눠 받는다
import "pretendard/dist/web/variable/pretendardvariable-dynamic-subset.css";
// 코드·파일 경로·버전용 고정폭 글꼴(영문만). 한글은 늘 Pretendard로 쓴다
import "@fontsource/jetbrains-mono/latin-400.css";
import "@fontsource/jetbrains-mono/latin-600.css";
import "./styles.css";

createRoot(document.getElementById("root")).render(<App />);
