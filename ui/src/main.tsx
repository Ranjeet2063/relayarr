import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { initAccent } from "./accent";
import "./index.css";

initAccent();

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
