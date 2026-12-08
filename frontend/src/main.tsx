// Entry: global styles and the router.

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import { Shell } from "./components/Shell";
import { ChangeSet } from "./pages/ChangeSet";
import { Finding } from "./pages/Finding";
import { Home } from "./pages/Home";
import { Intake } from "./pages/Intake";
import { Inventory } from "./pages/Inventory";
import { Investigate } from "./pages/Investigate";
import { NewRun } from "./pages/NewRun";
import { NotFound } from "./pages/NotFound";
import { Overview } from "./pages/Overview";
import { Plans } from "./pages/Plans";
import { Prioritise } from "./pages/Prioritise";
import { Report } from "./pages/Report";
import { Risks } from "./pages/Risks";
import { RunLayout } from "./pages/RunLayout";
import { Sandbox } from "./pages/Sandbox";
import { SettingsPage } from "./pages/Settings";
import "./styles/tokens.css";
import "./styles/base.css";

const root = document.getElementById("root");
if (!root) throw new Error("no #root element");

createRoot(root).render(
  <StrictMode>
    <BrowserRouter>
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<Home />} />
          <Route path="new" element={<NewRun />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="runs/:runId" element={<RunLayout />}>
            <Route index element={<Overview />} />
            <Route path="intake" element={<Intake />} />
            <Route path="inventory" element={<Inventory />} />
            <Route path="risks" element={<Risks />} />
            <Route path="prioritise" element={<Prioritise />} />
            <Route path="plans" element={<Plans />} />
            <Route path="investigate" element={<Investigate />} />
            <Route path="change-set" element={<ChangeSet />} />
            <Route path="sandbox" element={<Sandbox />} />
            <Route path="report" element={<Report />} />
            <Route path="findings/:findingId" element={<Finding />} />
          </Route>
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </BrowserRouter>
  </StrictMode>,
);
