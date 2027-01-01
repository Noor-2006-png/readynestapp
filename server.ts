import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {
  createSession,
  deleteSession,
  generateId,
  getSession,
  hashPassword,
  loadDb,
  sanitizeUser,
  saveDb,
  todayIso,
  verifyPassword,
  type EmployeeRecord,
  type ProjectRecord,
  type StoredUser,
} from './server/store.ts';

interface AuthedRequest extends Request {
  authUser?: StoredUser;
  authToken?: string;
}

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function cleanString(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, maxLen);
}

function isValidUrl(value: string): boolean {
  if (!value) return true;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function parseToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    const token = header.slice(7).trim();
    if (token) return token;
  }
  const cookieHeader = req.headers.cookie;
  if (cookieHeader) {
    const parts = cookieHeader.split(';');
    for (const part of parts) {
      const [k, ...rest] = part.trim().split('=');
      if (k === 'rnc_session') {
        return decodeURIComponent(rest.join('='));
      }
    }
  }
  return null;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = parseToken(req);
  const session = getSession(token);
  if (!session) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  const db = loadDb();
  const user = db.users.find((u) => u.id === session.userId);
  if (!user) {
    deleteSession(token);
    res.status(401).json({ error: 'Session user not found. Please sign in again.' });
    return;
  }
  req.authUser = user;
  req.authToken = session.token;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser || req.authUser.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required for this action.' });
    return;
  }
  next();
}

function sanitizeEmployeeForPeer(emp: EmployeeRecord, viewer: StoredUser) {
  if (viewer.role === 'admin' || emp.id === viewer.employeeId) {
    return emp;
  }
  return {
    ...emp,
    salaryBand: 'Restricted',
    phone: emp.phone.slice(0, 6) + ' •••••',
  };
}

function daysBetween(startDate: string, endDate: string): number {
  const s = new Date(startDate + 'T00:00:00Z');
  const e = new Date(endDate + 'T00:00:00Z');
  if (Number.isNaN(s.getTime()) || Number.isNaN(e.getTime())) return 0;
  const diff = Math.round((e.getTime() - s.getTime()) / (1000 * 60 * 60 * 24)) + 1;
  return diff > 0 ? Math.min(diff, 180) : 0;
}

function currentTimeHHMM(): string {
  const d = new Date();
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function computeHours(checkIn: string, checkOut: string): number {
  const [ih, im] = checkIn.split(':').map(Number);
  const [oh, om] = checkOut.split(':').map(Number);
  if ([ih, im, oh, om].some((n) => Number.isNaN(n))) return 0;
  const mins = Math.max(0, oh * 60 + om - (ih * 60 + im));
  return Math.round((mins / 60) * 100) / 100;
}

async function startServer() {
  // Ensure database is initialized once on boot
  loadDb();

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Public summary metrics (no PII)
  app.get('/api/public/summary', (_req, res) => {
    const db = loadDb();
    const activeEmployees = db.employees.filter((e) => e.status !== 'Inactive').length;
    const activeProjects = db.projects.filter((p) => p.status !== 'Completed').length;
    const completedProjects = db.projects.filter((p) => p.status === 'Completed').length;
    const openRoles = db.jobs.filter((j) => j.status === 'Open').length;
    const previewProjects = db.projects.slice(0, 4).map((p) => ({
      id: p.id,
      name: p.name,
      category: p.category,
      progress: p.progress,
      status: p.status,
    }));
    res.json({
      activeEmployees,
      activeProjects,
      completedProjects,
      openRoles,
      verifiedCredentials: db.credentials.filter((c) => c.status === 'Verified').length,
      previewProjects,
    });
  });

  // Public 45-Day Cohort Internship Tracks (aligned with ReadyNest programs)
  app.get('/api/public/tracks', (_req, res) => {
    res.json([
      {
        id: 'track-fullstack',
        code: 'RNC-INT-01',
        title: 'Full-Stack Engineering',
        duration: '45 Days · 6 Weeks',
        modes: 'Remote / Offline',
        stack: 'Next.js · React · TypeScript · Node.js · MongoDB',
        stipend: '₹0 – ₹8,000 (performance-based)',
        fee: '₹499 one-time registration & training',
        summary: 'Ship production-grade web applications spanning responsive frontends, REST APIs, authentication, and database modeling.',
        deliverables: [
          'Live corporate website and role-based operations portal',
          'REST APIs with input validation and RBAC protection',
          'Public deployment with GitHub & LinkedIn project write-up',
        ],
      },
      {
        id: 'track-ai',
        code: 'RNC-INT-02',
        title: 'AI, GenAI & Automation',
        duration: '45 Days · 6 Weeks',
        modes: 'Remote / Offline',
        stack: 'Python · RAG Pipelines · Chatbots · Workflow Automation',
        stipend: '₹0 – ₹8,000 (performance-based)',
        fee: '₹499 one-time registration & training',
        summary: 'Build practical chatbots, retrieval-augmented workflows, and Python automation pipelines solving real business bottlenecks.',
        deliverables: [
          'Customer support or lead-triage chatbot prototype',
          'Scheduled Python ETL and notification pipeline',
          'Evaluation benchmark and deployment documentation',
        ],
      },
      {
        id: 'track-frontend',
        code: 'RNC-INT-03',
        title: 'Frontend Architecture & UI/UX',
        duration: '45 Days · 6 Weeks',
        modes: 'Remote / Offline',
        stack: 'React · Tailwind CSS · Figma · Design Systems',
        stipend: '₹0 – ₹8,000 (performance-based)',
        fee: '₹499 one-time registration & training',
        summary: 'Craft accessible, high-conversion interfaces, reusable component libraries, and responsive layouts reviewed by senior designers.',
        deliverables: [
          'Structured Figma-to-code component library',
          'WCAG AA contrast and keyboard-navigation audit',
          'Responsive multi-page marketing and dashboard UI',
        ],
      },
      {
        id: 'track-cloud',
        code: 'RNC-INT-04',
        title: 'Cybersecurity & Cloud',
        duration: '45 Days · 6 Weeks',
        modes: 'Remote / Offline',
        stack: 'RBAC · Auth · Docker · AWS · API Security',
        stipend: '₹0 – ₹8,000 (performance-based)',
        fee: '₹499 one-time registration & training',
        summary: 'Harden web applications, enforce role-based access control, containerize services, and ship reliable cloud deployments.',
        deliverables: [
          'Authentication & RBAC hardening audit report',
          'Containerized Node.js/React deployment pipeline',
          'Automated vulnerability and header verification checklist',
        ],
      },
      {
        id: 'track-data',
        code: 'RNC-INT-05',
        title: 'Data Analytics & BI',
        duration: '45 Days · 6 Weeks',
        modes: 'Remote / Offline',
        stack: 'SQL · Python · Dashboards · Cohort Metrics',
        stipend: '₹0 – ₹8,000 (performance-based)',
        fee: '₹499 one-time registration & training',
        summary: 'Transform raw operational telemetry into clear executive dashboards, retention reports, and actionable KPI summaries.',
        deliverables: [
          'Cleaned analytics dataset and transformation scripts',
          'Executive KPI dashboard with trend comparisons',
          'Stakeholder insight brief with recommendations',
        ],
      },
      {
        id: 'track-product',
        code: 'RNC-INT-06',
        title: 'Product & Growth Ops',
        duration: '45 Days · 6 Weeks',
        modes: 'Remote / Offline',
        stack: 'Roadmaps · User Research · SEO · Launch Experiments',
        stipend: '₹0 – ₹8,000 (performance-based)',
        fee: '₹499 one-time registration & training',
        summary: 'Work alongside engineering leads on user discovery, launch experiments, conversion tracking, and product specifications.',
        deliverables: [
          'Product requirements brief and user journey map',
          'SEO and conversion experiment backlog',
          'Weekly sprint demo and launch retrospective',
        ],
      },
    ]);
  });

  // Public Credential Verification (non-PII verification only)
  app.get('/api/credentials/verify', (req, res) => {
    const code = cleanString(req.query.code, 60).toUpperCase();
    if (!code) {
      res.status(400).json({ error: 'Enter a credential verification code.' });
      return;
    }
    const db = loadDb();
    const record = db.credentials.find((c) => c.verificationCode.toUpperCase() === code);
    if (!record) {
      res.status(404).json({ error: 'No matching certificate or letter of recommendation found for this code.' });
      return;
    }
    res.json({
      verificationCode: record.verificationCode,
      holderName: record.holderName,
      credentialType: record.credentialType,
      track: record.track,
      cohort: record.cohort,
      mode: record.mode,
      mentorName: record.mentorName,
      issuedDate: record.issuedDate,
      status: record.status,
      achievementSummary: record.achievementSummary,
    });
  });

  // Authentication routes
  app.post('/api/auth/login', (req, res) => {
    const email = cleanString(req.body?.email, 160).toLowerCase();
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!EMAIL_RE.test(email) || password.length < 4 || password.length > 128) {
      res.status(400).json({ error: 'Enter a valid email address and password.' });
      return;
    }
    const db = loadDb();
    const user = db.users.find((u) => u.email.toLowerCase() === email);
    if (!user || !verifyPassword(password, user.passwordHash, user.passwordSalt)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }
    const token = createSession(user.id);
    const isSecure = req.secure || req.headers['x-forwarded-proto'] === 'https';
    res.setHeader(
      'Set-Cookie',
      `rnc_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Max-Age=604800; SameSite=${isSecure ? 'None; Secure' : 'Lax'}`,
    );
    const employee = db.employees.find((e) => e.id === user.employeeId) || null;
    res.json({ token, user: sanitizeUser(user), employee });
  });

  app.post('/api/auth/logout', (req: AuthedRequest, res) => {
    const token = parseToken(req);
    deleteSession(token);
    res.setHeader('Set-Cookie', 'rnc_session=; Path=/; HttpOnly; Max-Age=0; SameSite=Lax');
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const employee = db.employees.find((e) => e.id === user.employeeId) || null;
    res.json({ user: sanitizeUser(user), employee });
  });

  app.post('/api/auth/change-password', requireAuth, (req: AuthedRequest, res) => {
    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
    if (newPassword.length < 6 || newPassword.length > 128) {
      res.status(400).json({ error: 'New password must be between 6 and 128 characters.' });
      return;
    }
    const db = loadDb();
    const user = db.users.find((u) => u.id === req.authUser!.id);
    if (!user || !verifyPassword(currentPassword, user.passwordHash, user.passwordSalt)) {
      res.status(400).json({ error: 'Current password is incorrect.' });
      return;
    }
    const nextCreds = hashPassword(newPassword);
    user.passwordHash = nextCreds.hash;
    user.passwordSalt = nextCreds.salt;
    saveDb(db);
    res.json({ ok: true, message: 'Password updated successfully.' });
  });

  // Global Portal Search (RBAC-filtered)
  app.get('/api/portal/search', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const q = cleanString(req.query.q, 80).toLowerCase();
    if (!q) {
      res.json({ employees: [], projects: [], enquiries: [], jobs: [] });
      return;
    }
    const employees = db.employees
      .filter(
        (e) =>
          e.name.toLowerCase().includes(q) ||
          e.roleTitle.toLowerCase().includes(q) ||
          e.department.toLowerCase().includes(q) ||
          e.employeeCode.toLowerCase().includes(q),
      )
      .slice(0, 5)
      .map((e) => ({
        id: e.id,
        title: e.name,
        subtitle: `${e.roleTitle} · ${e.department}`,
        route: '/portal/employees',
      }));

    const projectPool =
      user.role === 'admin'
        ? db.projects
        : db.projects.filter(
            (p) => p.leadEmployeeId === user.employeeId || p.memberIds.includes(user.employeeId),
          );
    const projects = projectPool
      .filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          p.client.toLowerCase().includes(q) ||
          p.projectCode.toLowerCase().includes(q) ||
          p.category.toLowerCase().includes(q),
      )
      .slice(0, 5)
      .map((p) => ({
        id: p.id,
        title: p.name,
        subtitle: `${p.client} · ${p.progress}% · ${p.status}`,
        route: '/portal/projects',
      }));

    const enquiries =
      user.role === 'admin'
        ? db.enquiries
            .filter(
              (e) =>
                e.name.toLowerCase().includes(q) ||
                e.company.toLowerCase().includes(q) ||
                e.service.toLowerCase().includes(q),
            )
            .slice(0, 4)
            .map((e) => ({
              id: e.id,
              title: `${e.name} — ${e.company}`,
              subtitle: `${e.service} · ${e.status}`,
              route: '/portal/enquiries',
            }))
        : [];

    const jobs =
      user.role === 'admin'
        ? db.jobs
            .filter(
              (j) =>
                j.title.toLowerCase().includes(q) ||
                j.department.toLowerCase().includes(q) ||
                j.code.toLowerCase().includes(q),
            )
            .slice(0, 4)
            .map((j) => ({
              id: j.id,
              title: j.title,
              subtitle: `${j.department} · ${j.status}`,
              route: '/portal/careers',
            }))
        : [];

    res.json({ employees, projects, enquiries, jobs });
  });

  // Dashboard
  app.get('/api/dashboard', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const today = todayIso();

    const activeEmployees = db.employees.filter((e) => e.status === 'Active').length;
    const totalEmployees = db.employees.length;
    const visibleProjects =
      user.role === 'admin'
        ? db.projects
        : db.projects.filter(
            (p) => p.leadEmployeeId === user.employeeId || p.memberIds.includes(user.employeeId),
          );
    const openProjectsCount = visibleProjects.filter((p) => p.status !== 'Completed').length;
    const completedProjectsCount = visibleProjects.filter((p) => p.status === 'Completed').length;
    const todayAttendance = db.attendance.find(
      (a) => a.employeeId === user.employeeId && a.date === today,
    ) || null;
    const presentTodayCount = db.attendance.filter(
      (a) => a.date === today && a.status !== 'Absent',
    ).length;
    const relevantLeaves =
      user.role === 'admin'
        ? db.leaves
        : db.leaves.filter((l) => l.employeeId === user.employeeId);
    const pendingLeavesCount = relevantLeaves.filter((l) => l.status === 'Pending').length;

    // Aggregated real department headcount
    const deptCounts = new Map<string, number>();
    for (const emp of db.employees) {
      if (emp.status !== 'Inactive') {
        deptCounts.set(emp.department, (deptCounts.get(emp.department) || 0) + 1);
      }
    }
    const departmentBreakdown = Array.from(deptCounts.entries())
      .map(([department, count]) => ({ department, count }))
      .sort((a, b) => b.count - a.count);

    // Aggregated real project status breakdown
    const statusOrder: ProjectRecord['status'][] = ['Planning', 'In Progress', 'Review', 'Completed', 'On Hold'];
    const projectStatusBreakdown = statusOrder.map((status) => ({
      status,
      count: visibleProjects.filter((p) => p.status === status).length,
    }));

    // Average project progress
    const avgProgress =
      visibleProjects.length > 0
        ? Math.round(visibleProjects.reduce((acc, p) => acc + p.progress, 0) / visibleProjects.length)
        : 0;

    // Real attendance trend for last 7 dates present (or past 5 days rolling)
    const attendanceTrend: Array<{ date: string; label: string; present: number; hours: number }> = [];
    for (let i = 4; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const iso = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      const label = d.toLocaleDateString('en-US', { weekday: 'short' });
      const dayRecords = db.attendance.filter((a) =>
        user.role === 'admin' ? a.date === iso && a.status !== 'Absent' : a.date === iso && a.employeeId === user.employeeId,
      );
      const hours = Math.round(dayRecords.reduce((acc, r) => acc + (r.hoursWorked || 0), 0) * 10) / 10;
      attendanceTrend.push({ date: iso, label, present: dayRecords.length, hours });
    }

    const base = {
      role: user.role,
      today,
      todayAttendance,
      metrics: {
        totalEmployees,
        activeEmployees,
        totalProjects: visibleProjects.length,
        openProjectsCount,
        completedProjectsCount,
        presentTodayCount,
        pendingLeavesCount,
        avgProgress,
        newEnquiriesCount: user.role === 'admin' ? db.enquiries.filter((e) => e.status === 'New').length : 0,
        totalEnquiriesCount: user.role === 'admin' ? db.enquiries.length : 0,
        openJobsCount: db.jobs.filter((j) => j.status === 'Open').length,
        applicationsCount: user.role === 'admin' ? db.applications.length : 0,
      },
      departmentBreakdown,
      projectStatusBreakdown,
      attendanceTrend,
      projects: visibleProjects.slice(0, 6),
      recentLeaves: relevantLeaves
        .slice()
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
        .slice(0, 5),
      recentEnquiries:
        user.role === 'admin'
          ? db.enquiries
              .slice()
              .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
              .slice(0, 5)
          : [],
    };
    res.json(base);
  });

  // Employees
  app.get('/api/employees', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const search = cleanString(req.query.search, 100).toLowerCase();
    const department = cleanString(req.query.department, 60);
    const status = cleanString(req.query.status, 40);

    let list = db.employees.map((e) => sanitizeEmployeeForPeer(e, user));
    if (department && department !== 'All') {
      list = list.filter((e) => e.department === department);
    }
    if (status && status !== 'All') {
      list = list.filter((e) => e.status === status);
    }
    if (search) {
      list = list.filter(
        (e) =>
          e.name.toLowerCase().includes(search) ||
          e.email.toLowerCase().includes(search) ||
          e.roleTitle.toLowerCase().includes(search) ||
          e.employeeCode.toLowerCase().includes(search),
      );
    }
    res.json(list);
  });

  app.post('/api/employees', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const name = cleanString(req.body?.name, 100);
    const email = cleanString(req.body?.email, 160).toLowerCase();
    const roleTitle = cleanString(req.body?.roleTitle, 100);
    const department = cleanString(req.body?.department, 60);
    const phone = cleanString(req.body?.phone, 40);
    const location = cleanString(req.body?.location, 100) || 'Bengaluru, India';
    const managerName = cleanString(req.body?.managerName, 100) || 'Aarav Mehta';
    const salaryBand = cleanString(req.body?.salaryBand, 40) || 'L3 Engineer';
    const joinedDate = DATE_RE.test(String(req.body?.joinedDate)) ? String(req.body.joinedDate) : todayIso();
    const employmentType = ['Full-Time', 'Contract', 'Hybrid'].includes(req.body?.employmentType)
      ? (req.body.employmentType as EmployeeRecord['employmentType'])
      : 'Full-Time';
    const status = ['Active', 'On Leave', 'Inactive'].includes(req.body?.status)
      ? (req.body.status as EmployeeRecord['status'])
      : 'Active';
    const accessRole = req.body?.accessRole === 'admin' ? 'admin' : 'employee';
    const skills = Array.isArray(req.body?.skills)
      ? req.body.skills
          .map((s: unknown) => cleanString(s, 40))
          .filter(Boolean)
          .slice(0, 12)
      : cleanString(req.body?.skillsText, 240)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .slice(0, 12);

    if (!name || !EMAIL_RE.test(email) || !roleTitle || !department) {
      res.status(400).json({ error: 'Name, valid email, role title, and department are required.' });
      return;
    }

    const db = loadDb();
    if (db.employees.some((e) => e.email.toLowerCase() === email)) {
      res.status(409).json({ error: 'An employee with this email already exists.' });
      return;
    }

    const nextNum = 1001 + db.employees.length + Math.floor(Math.random() * 9);
    const now = new Date().toISOString();
    const record: EmployeeRecord = {
      id: generateId('emp'),
      employeeCode: `RNC-${nextNum}`,
      name,
      email,
      phone: phone || 'Not provided',
      roleTitle,
      department,
      location,
      employmentType,
      status,
      joinedDate,
      managerName,
      salaryBand,
      skills,
      accessRole,
      updatedAt: now,
    };
    db.employees.unshift(record);

    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (password.length >= 6 && password.length <= 128) {
      const creds = hashPassword(password);
      db.users.push({
        id: generateId('usr'),
        email,
        passwordHash: creds.hash,
        passwordSalt: creds.salt,
        role: accessRole,
        name,
        employeeId: record.id,
        title: roleTitle,
        department,
        createdAt: now,
      });
    }

    saveDb(db);
    res.status(201).json(record);
  });

  app.patch('/api/employees/:id', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const emp = db.employees.find((e) => e.id === req.params.id);
    if (!emp) {
      res.status(404).json({ error: 'Employee not found.' });
      return;
    }
    const isAdmin = user.role === 'admin';
    const isSelf = emp.id === user.employeeId;
    if (!isAdmin && !isSelf) {
      res.status(403).json({ error: 'You can only update your own contact profile.' });
      return;
    }

    if (req.body?.phone !== undefined) emp.phone = cleanString(req.body.phone, 40) || emp.phone;
    if (req.body?.location !== undefined) emp.location = cleanString(req.body.location, 100) || emp.location;
    if (req.body?.skills !== undefined && Array.isArray(req.body.skills)) {
      emp.skills = req.body.skills.map((s: unknown) => cleanString(s, 40)).filter(Boolean).slice(0, 12);
    }

    if (isAdmin) {
      if (req.body?.name !== undefined) {
        const name = cleanString(req.body.name, 100);
        if (name) emp.name = name;
      }
      if (req.body?.roleTitle !== undefined) {
        const title = cleanString(req.body.roleTitle, 100);
        if (title) emp.roleTitle = title;
      }
      if (req.body?.department !== undefined) {
        const dept = cleanString(req.body.department, 60);
        if (dept) emp.department = dept;
      }
      if (req.body?.managerName !== undefined) emp.managerName = cleanString(req.body.managerName, 100);
      if (req.body?.salaryBand !== undefined) emp.salaryBand = cleanString(req.body.salaryBand, 40);
      if (['Full-Time', 'Contract', 'Hybrid'].includes(req.body?.employmentType)) {
        emp.employmentType = req.body.employmentType;
      }
      if (['Active', 'On Leave', 'Inactive'].includes(req.body?.status)) {
        emp.status = req.body.status;
      }
      if (['admin', 'employee'].includes(req.body?.accessRole)) {
        emp.accessRole = req.body.accessRole;
        const linked = db.users.find((u) => u.employeeId === emp.id);
        if (linked) {
          linked.role = emp.accessRole;
          linked.name = emp.name;
          linked.title = emp.roleTitle;
          linked.department = emp.department;
        }
      }
    }

    emp.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(sanitizeEmployeeForPeer(emp, user));
  });

  app.delete('/api/employees/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const db = loadDb();
    if (req.params.id === req.authUser!.employeeId) {
      res.status(400).json({ error: 'You cannot delete your own active administrator profile.' });
      return;
    }
    const idx = db.employees.findIndex((e) => e.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Employee not found.' });
      return;
    }
    db.employees.splice(idx, 1);
    db.users = db.users.filter((u) => u.employeeId !== req.params.id);
    saveDb(db);
    res.json({ ok: true });
  });

  // Projects
  app.get('/api/projects', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const status = cleanString(req.query.status, 40);
    const search = cleanString(req.query.search, 100).toLowerCase();
    let list = db.projects.slice();
    if (req.authUser!.role !== 'admin') {
      list = list.filter(
        (p) => p.leadEmployeeId === req.authUser!.employeeId || p.memberIds.includes(req.authUser!.employeeId),
      );
    }
    if (status && status !== 'All') {
      list = list.filter((p) => p.status === status);
    }
    if (search) {
      list = list.filter(
        (p) =>
          p.name.toLowerCase().includes(search) ||
          p.client.toLowerCase().includes(search) ||
          p.category.toLowerCase().includes(search) ||
          p.projectCode.toLowerCase().includes(search),
      );
    }
    res.json(list);
  });

  app.post('/api/projects', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
    const name = cleanString(req.body?.name, 120);
    const client = cleanString(req.body?.client, 100);
    const category = cleanString(req.body?.category, 60) || 'React & Next.js';
    const description = cleanString(req.body?.description, 600);
    const budget = cleanString(req.body?.budget, 40) || '$50,000';
    const startDate = DATE_RE.test(String(req.body?.startDate)) ? String(req.body.startDate) : todayIso();
    const dueDate = DATE_RE.test(String(req.body?.dueDate)) ? String(req.body.dueDate) : todayIso();
    const status = ['Planning', 'In Progress', 'Review', 'Completed', 'On Hold'].includes(req.body?.status)
      ? (req.body.status as ProjectRecord['status'])
      : 'Planning';
    const priority = ['Low', 'Medium', 'High', 'Critical'].includes(req.body?.priority)
      ? (req.body.priority as ProjectRecord['priority'])
      : 'Medium';
    const progress = Math.max(0, Math.min(100, Number(req.body?.progress) || 0));

    if (!name || !client) {
      res.status(400).json({ error: 'Project name and client name are required.' });
      return;
    }

    const db = loadDb();
    const leadId = cleanString(req.body?.leadEmployeeId, 60) || db.employees[0]?.id || 'emp-1001';
    const lead = db.employees.find((e) => e.id === leadId);
    const memberIds = Array.isArray(req.body?.memberIds)
      ? Array.from(new Set([...req.body.memberIds.map((m: unknown) => cleanString(m, 60)), leadId])).filter(Boolean)
      : [leadId];

    const record: ProjectRecord = {
      id: generateId('prj'),
      projectCode: `PRJ-${201 + db.projects.length}`,
      name,
      client,
      category,
      leadEmployeeId: lead?.id || leadId,
      leadName: lead?.name || 'Aarav Mehta',
      memberIds,
      status,
      priority,
      progress: status === 'Completed' ? 100 : progress,
      startDate,
      dueDate,
      budget,
      description,
      updatedAt: new Date().toISOString(),
    };
    db.projects.unshift(record);
    saveDb(db);
    res.status(201).json(record);
  });

  app.patch('/api/projects/:id', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const project = db.projects.find((p) => p.id === req.params.id);
    if (!project) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }
    const isAdmin = user.role === 'admin';
    const isMember =
      project.leadEmployeeId === user.employeeId || project.memberIds.includes(user.employeeId);
    if (!isAdmin && !isMember) {
      res.status(403).json({ error: 'You are not assigned to this project.' });
      return;
    }

    if (req.body?.progress !== undefined) {
      project.progress = Math.max(0, Math.min(100, Number(req.body.progress) || 0));
    }
    if (['Planning', 'In Progress', 'Review', 'Completed', 'On Hold'].includes(req.body?.status)) {
      project.status = req.body.status;
      if (project.status === 'Completed') project.progress = 100;
    }

    if (isAdmin) {
      if (req.body?.name !== undefined) project.name = cleanString(req.body.name, 120) || project.name;
      if (req.body?.client !== undefined) project.client = cleanString(req.body.client, 100) || project.client;
      if (req.body?.category !== undefined) project.category = cleanString(req.body.category, 60) || project.category;
      if (req.body?.budget !== undefined) project.budget = cleanString(req.body.budget, 40) || project.budget;
      if (req.body?.description !== undefined) project.description = cleanString(req.body.description, 600);
      if (DATE_RE.test(String(req.body?.startDate))) project.startDate = String(req.body.startDate);
      if (DATE_RE.test(String(req.body?.dueDate))) project.dueDate = String(req.body.dueDate);
      if (['Low', 'Medium', 'High', 'Critical'].includes(req.body?.priority)) {
        project.priority = req.body.priority;
      }
      if (req.body?.leadEmployeeId !== undefined) {
        const lead = db.employees.find((e) => e.id === cleanString(req.body.leadEmployeeId, 60));
        if (lead) {
          project.leadEmployeeId = lead.id;
          project.leadName = lead.name;
          if (!project.memberIds.includes(lead.id)) project.memberIds.push(lead.id);
        }
      }
      if (Array.isArray(req.body?.memberIds)) {
        project.memberIds = Array.from(
          new Set([...req.body.memberIds.map((m: unknown) => cleanString(m, 60)), project.leadEmployeeId]),
        ).filter(Boolean);
      }
    }

    project.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(project);
  });

  app.delete('/api/projects/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const idx = db.projects.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }
    db.projects.splice(idx, 1);
    saveDb(db);
    res.json({ ok: true });
  });

  // Attendance
  app.get('/api/attendance', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const date = cleanString(req.query.date, 20);
    let list = db.attendance.slice();
    if (user.role !== 'admin') {
      list = list.filter((a) => a.employeeId === user.employeeId);
    }
    if (DATE_RE.test(date)) {
      list = list.filter((a) => a.date === date);
    }
    list.sort((a, b) => b.date.localeCompare(a.date) || b.checkIn.localeCompare(a.checkIn));
    res.json(list);
  });

  app.post('/api/attendance/check-in', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const date = todayIso();
    const existing = db.attendance.find((a) => a.employeeId === user.employeeId && a.date === date);
    if (existing) {
      res.status(409).json({ error: 'You have already checked in today.' });
      return;
    }
    const nowTime = currentTimeHHMM();
    const [hh, mm] = nowTime.split(':').map(Number);
    const workMode = req.body?.status === 'Remote' ? 'Remote' : hh > 9 || (hh === 9 && mm > 30) ? 'Late' : 'Present';
    const record = {
      id: generateId('att'),
      employeeId: user.employeeId,
      employeeName: user.name,
      department: user.department,
      date,
      checkIn: nowTime,
      checkOut: null,
      hoursWorked: 0,
      status: workMode as 'Present' | 'Late' | 'Remote',
      notes: cleanString(req.body?.notes, 200),
      updatedAt: new Date().toISOString(),
    };
    db.attendance.unshift(record);
    saveDb(db);
    res.status(201).json(record);
  });

  app.post('/api/attendance/check-out', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const date = todayIso();
    const existing = db.attendance.find((a) => a.employeeId === user.employeeId && a.date === date);
    if (!existing) {
      res.status(400).json({ error: 'No check-in record found for today.' });
      return;
    }
    if (existing.checkOut) {
      res.status(409).json({ error: 'You have already checked out today.' });
      return;
    }
    const nowTime = currentTimeHHMM();
    existing.checkOut = nowTime;
    existing.hoursWorked = computeHours(existing.checkIn, nowTime);
    if (req.body?.notes) {
      existing.notes = cleanString(req.body.notes, 200);
    }
    existing.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(existing);
  });

  app.post('/api/attendance', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const employeeId = cleanString(req.body?.employeeId, 60);
    const emp = db.employees.find((e) => e.id === employeeId);
    if (!emp) {
      res.status(400).json({ error: 'Select a valid employee.' });
      return;
    }
    const date = DATE_RE.test(String(req.body?.date)) ? String(req.body.date) : todayIso();
    const checkIn = cleanString(req.body?.checkIn, 10) || '09:00';
    const checkOut = cleanString(req.body?.checkOut, 10) || null;
    const status = ['Present', 'Late', 'Remote', 'Half Day', 'Absent'].includes(req.body?.status)
      ? req.body.status
      : 'Present';
    const hoursWorked = checkOut && status !== 'Absent' ? computeHours(checkIn, checkOut) : 0;

    const record = {
      id: generateId('att'),
      employeeId: emp.id,
      employeeName: emp.name,
      department: emp.department,
      date,
      checkIn: status === 'Absent' ? '00:00' : checkIn,
      checkOut: status === 'Absent' ? null : checkOut,
      hoursWorked,
      status,
      notes: cleanString(req.body?.notes, 200),
      updatedAt: new Date().toISOString(),
    };
    db.attendance.unshift(record);
    saveDb(db);
    res.status(201).json(record);
  });

  // Leaves
  app.get('/api/leaves', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const status = cleanString(req.query.status, 30);
    let list = db.leaves.slice();
    if (user.role !== 'admin') {
      list = list.filter((l) => l.employeeId === user.employeeId);
    }
    if (status && status !== 'All') {
      list = list.filter((l) => l.status === status);
    }
    list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json(list);
  });

  app.post('/api/leaves', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const startDate = String(req.body?.startDate || '');
    const endDate = String(req.body?.endDate || '');
    const reason = cleanString(req.body?.reason, 400);
    const leaveType = ['Annual', 'Sick', 'Casual', 'Parental', 'Remote Work'].includes(req.body?.leaveType)
      ? req.body.leaveType
      : 'Casual';

    if (!DATE_RE.test(startDate) || !DATE_RE.test(endDate)) {
      res.status(400).json({ error: 'Select valid start and end dates.' });
      return;
    }
    const days = daysBetween(startDate, endDate);
    if (days <= 0) {
      res.status(400).json({ error: 'End date must be on or after the start date.' });
      return;
    }
    if (!reason) {
      res.status(400).json({ error: 'Provide a short reason for your leave request.' });
      return;
    }
    const now = new Date().toISOString();
    const record = {
      id: generateId('lv'),
      employeeId: user.employeeId,
      employeeName: user.name,
      department: user.department,
      leaveType,
      startDate,
      endDate,
      days,
      reason,
      status: 'Pending' as const,
      reviewerName: null,
      reviewNote: '',
      createdAt: now,
      updatedAt: now,
    };
    db.leaves.unshift(record);
    saveDb(db);
    res.status(201).json(record);
  });

  app.patch('/api/leaves/:id', requireAuth, (req: AuthedRequest, res) => {
    const db = loadDb();
    const user = req.authUser!;
    const leave = db.leaves.find((l) => l.id === req.params.id);
    if (!leave) {
      res.status(404).json({ error: 'Leave request not found.' });
      return;
    }

    const nextStatus = req.body?.status;
    if (user.role === 'admin') {
      if (!['Approved', 'Rejected', 'Pending', 'Cancelled'].includes(nextStatus)) {
        res.status(400).json({ error: 'Invalid status transition.' });
        return;
      }
      leave.status = nextStatus;
      leave.reviewerName = user.name;
      if (req.body?.reviewNote !== undefined) {
        leave.reviewNote = cleanString(req.body.reviewNote, 300);
      }
      if (nextStatus === 'Approved') {
        const emp = db.employees.find((e) => e.id === leave.employeeId);
        const today = todayIso();
        if (emp && leave.leaveType !== 'Remote Work' && leave.startDate <= today && leave.endDate >= today) {
          emp.status = 'On Leave';
        }
      }
    } else {
      if (leave.employeeId !== user.employeeId || leave.status !== 'Pending' || nextStatus !== 'Cancelled') {
        res.status(403).json({ error: 'Employees can only cancel their own pending leave requests.' });
        return;
      }
      leave.status = 'Cancelled';
    }
    leave.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(leave);
  });

  app.delete('/api/leaves/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const idx = db.leaves.findIndex((l) => l.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Leave request not found.' });
      return;
    }
    db.leaves.splice(idx, 1);
    saveDb(db);
    res.json({ ok: true });
  });

  // Public contact / enquiries
  app.post('/api/enquiries', (req, res) => {
    const name = cleanString(req.body?.name, 100);
    const email = cleanString(req.body?.email, 160).toLowerCase();
    const phone = cleanString(req.body?.phone, 40);
    const company = cleanString(req.body?.company, 120);
    const service = cleanString(req.body?.service, 100) || 'General Enquiry';
    const budgetRange = cleanString(req.body?.budgetRange, 60) || 'To be discussed';
    const message = cleanString(req.body?.message, 1500);

    if (!name || !EMAIL_RE.test(email) || message.length < 10) {
      res.status(400).json({ error: 'Please provide your name, a valid email, and a short message (at least 10 characters).' });
      return;
    }
    const db = loadDb();
    const now = new Date().toISOString();
    const record = {
      id: generateId('enq'),
      name,
      email,
      phone,
      company: company || 'Independent',
      service,
      budgetRange,
      message,
      status: 'New' as const,
      internalNote: '',
      createdAt: now,
      updatedAt: now,
    };
    db.enquiries.unshift(record);
    saveDb(db);
    res.status(201).json({ id: record.id, message: 'Thank you. Our team has received your enquiry and will respond within one business day.' });
  });

  app.get('/api/enquiries', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const status = cleanString(req.query.status, 40);
    let list = db.enquiries.slice();
    if (status && status !== 'All') {
      list = list.filter((e) => e.status === status);
    }
    list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json(list);
  });

  app.patch('/api/enquiries/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const enq = db.enquiries.find((e) => e.id === req.params.id);
    if (!enq) {
      res.status(404).json({ error: 'Enquiry not found.' });
      return;
    }
    if (['New', 'Contacted', 'Qualified', 'Proposal Sent', 'Closed'].includes(req.body?.status)) {
      enq.status = req.body.status;
    }
    if (req.body?.internalNote !== undefined) {
      enq.internalNote = cleanString(req.body.internalNote, 600);
    }
    enq.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(enq);
  });

  app.delete('/api/enquiries/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const idx = db.enquiries.findIndex((e) => e.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Enquiry not found.' });
      return;
    }
    db.enquiries.splice(idx, 1);
    saveDb(db);
    res.json({ ok: true });
  });

  // Jobs (public read of Open; admin full CRUD)
  app.get('/api/jobs', (req, res) => {
    const db = loadDb();
    const includeClosed = req.query.all === 'true';
    if (includeClosed) {
      const token = parseToken(req);
      const session = getSession(token);
      const user = session ? db.users.find((u) => u.id === session.userId) : null;
      if (user && user.role === 'admin') {
        res.json(db.jobs);
        return;
      }
    }
    res.json(db.jobs.filter((j) => j.status === 'Open'));
  });

  app.post('/api/jobs', requireAuth, requireAdmin, (req, res) => {
    const title = cleanString(req.body?.title, 120);
    const department = cleanString(req.body?.department, 60);
    const location = cleanString(req.body?.location, 100) || 'Bengaluru / Hybrid';
    const workMode = ['On-Site', 'Hybrid', 'Remote'].includes(req.body?.workMode) ? req.body.workMode : 'Hybrid';
    const employmentType = ['Full-Time', 'Internship', 'Contract'].includes(req.body?.employmentType)
      ? req.body.employmentType
      : 'Full-Time';
    const experience = cleanString(req.body?.experience, 40) || '2+ Years';
    const compensation = cleanString(req.body?.compensation, 60) || 'Competitive';
    const summary = cleanString(req.body?.summary, 500);
    const requirements = Array.isArray(req.body?.requirements)
      ? req.body.requirements.map((r: unknown) => cleanString(r, 200)).filter(Boolean).slice(0, 10)
      : cleanString(req.body?.requirementsText, 1000)
          .split('\n')
          .map((r) => r.trim())
          .filter(Boolean)
          .slice(0, 10);

    if (!title || !department || !summary) {
      res.status(400).json({ error: 'Job title, department, and summary are required.' });
      return;
    }

    const db = loadDb();
    const record = {
      id: generateId('job'),
      code: `RNC-${department.slice(0, 3).toUpperCase()}-0${db.jobs.length + 1}`,
      title,
      department,
      location,
      workMode,
      employmentType,
      experience,
      compensation,
      summary,
      requirements,
      status: 'Open' as const,
      postedDate: todayIso(),
      updatedAt: new Date().toISOString(),
    };
    db.jobs.unshift(record);
    saveDb(db);
    res.status(201).json(record);
  });

  app.patch('/api/jobs/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job posting not found.' });
      return;
    }
    if (req.body?.title !== undefined) job.title = cleanString(req.body.title, 120) || job.title;
    if (req.body?.department !== undefined) job.department = cleanString(req.body.department, 60) || job.department;
    if (req.body?.location !== undefined) job.location = cleanString(req.body.location, 100) || job.location;
    if (req.body?.experience !== undefined) job.experience = cleanString(req.body.experience, 40) || job.experience;
    if (req.body?.compensation !== undefined) job.compensation = cleanString(req.body.compensation, 60) || job.compensation;
    if (req.body?.summary !== undefined) job.summary = cleanString(req.body.summary, 500) || job.summary;
    if (['On-Site', 'Hybrid', 'Remote'].includes(req.body?.workMode)) job.workMode = req.body.workMode;
    if (['Full-Time', 'Internship', 'Contract'].includes(req.body?.employmentType)) {
      job.employmentType = req.body.employmentType;
    }
    if (['Open', 'Closed'].includes(req.body?.status)) job.status = req.body.status;
    if (Array.isArray(req.body?.requirements)) {
      job.requirements = req.body.requirements.map((r: unknown) => cleanString(r, 200)).filter(Boolean).slice(0, 10);
    }
    job.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(job);
  });

  app.delete('/api/jobs/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const idx = db.jobs.findIndex((j) => j.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Job posting not found.' });
      return;
    }
    db.jobs.splice(idx, 1);
    saveDb(db);
    res.json({ ok: true });
  });

  // Job & Internship Track Applications (public submit, admin review)
  app.post('/api/applications', (req, res) => {
    const db = loadDb();
    const jobId = cleanString(req.body?.jobId, 60);
    const customTitle = cleanString(req.body?.trackTitle, 120);
    let resolvedJobId = jobId;
    let resolvedJobTitle = customTitle;

    if (jobId.startsWith('track-')) {
      if (!customTitle) {
        res.status(400).json({ error: 'Selected internship track is invalid.' });
        return;
      }
      resolvedJobId = jobId;
      resolvedJobTitle = `${customTitle} (45-Day Internship)`;
    } else {
      const job = db.jobs.find((j) => j.id === jobId && j.status === 'Open');
      if (!job) {
        res.status(400).json({ error: 'Selected job role is no longer open.' });
        return;
      }
      resolvedJobId = job.id;
      resolvedJobTitle = job.title;
    }

    const applicantName = cleanString(req.body?.applicantName, 100);
    const email = cleanString(req.body?.email, 160).toLowerCase();
    const phone = cleanString(req.body?.phone, 40);
    const linkedinUrl = cleanString(req.body?.linkedinUrl, 240);
    const portfolioUrl = cleanString(req.body?.portfolioUrl, 240);
    const experienceYears = cleanString(req.body?.experienceYears, 40);
    const coverLetter = cleanString(req.body?.coverLetter, 1500);

    if (!applicantName || !EMAIL_RE.test(email) || !phone || coverLetter.length < 20) {
      res.status(400).json({ error: 'Complete name, valid email, phone, and a brief cover note (20+ chars).' });
      return;
    }
    if (!isValidUrl(linkedinUrl) || !isValidUrl(portfolioUrl)) {
      res.status(400).json({ error: 'LinkedIn and portfolio links must start with https:// or http://.' });
      return;
    }
    const now = new Date().toISOString();
    const record = {
      id: generateId('app'),
      jobId: resolvedJobId,
      jobTitle: resolvedJobTitle,
      applicantName,
      email,
      phone,
      linkedinUrl,
      portfolioUrl,
      experienceYears: experienceYears || 'Not specified',
      coverLetter,
      status: 'New' as const,
      reviewerNote: '',
      createdAt: now,
      updatedAt: now,
    };
    db.applications.unshift(record);
    saveDb(db);
    res.status(201).json({ id: record.id, message: `Application submitted for ${resolvedJobTitle}. Our team will be in touch.` });
  });

  app.get('/api/applications', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const status = cleanString(req.query.status, 40);
    let list = db.applications.slice();
    if (status && status !== 'All') {
      list = list.filter((a) => a.status === status);
    }
    list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json(list);
  });

  app.patch('/api/applications/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const application = db.applications.find((a) => a.id === req.params.id);
    if (!application) {
      res.status(404).json({ error: 'Application not found.' });
      return;
    }
    if (['New', 'Reviewing', 'Shortlisted', 'Interview', 'Hired', 'Rejected'].includes(req.body?.status)) {
      application.status = req.body.status;
    }
    if (req.body?.reviewerNote !== undefined) {
      application.reviewerNote = cleanString(req.body.reviewerNote, 500);
    }
    application.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(application);
  });

  app.delete('/api/applications/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const idx = db.applications.findIndex((a) => a.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Application not found.' });
      return;
    }
    db.applications.splice(idx, 1);
    saveDb(db);
    res.json({ ok: true });
  });

  // Admin Credentials Management (Certificates & LORs)
  app.get('/api/credentials', requireAuth, requireAdmin, (_req, res) => {
    const db = loadDb();
    const list = db.credentials.slice().sort((a, b) => b.issuedDate.localeCompare(a.issuedDate));
    res.json(list);
  });

  app.post('/api/credentials', requireAuth, requireAdmin, (req, res) => {
    const holderName = cleanString(req.body?.holderName, 100);
    const track = cleanString(req.body?.track, 100);
    const cohort = cleanString(req.body?.cohort, 80) || 'Winter Cohort 2026-27';
    const mentorName = cleanString(req.body?.mentorName, 100) || 'Aarav Mehta';
    const achievementSummary = cleanString(req.body?.achievementSummary, 500);
    const credentialType = ['Completion Certificate', 'Letter of Recommendation', 'Cohort Distinction'].includes(
      req.body?.credentialType,
    )
      ? req.body.credentialType
      : 'Completion Certificate';
    const mode = ['Remote', 'Offline', 'Hybrid'].includes(req.body?.mode) ? req.body.mode : 'Remote';
    const issuedDate = DATE_RE.test(String(req.body?.issuedDate)) ? String(req.body.issuedDate) : todayIso();

    if (!holderName || !track || !achievementSummary) {
      res.status(400).json({ error: 'Holder name, track, and achievement summary are required.' });
      return;
    }

    const db = loadDb();
    const prefix =
      credentialType === 'Letter of Recommendation'
        ? 'RNC-LOR'
        : credentialType === 'Cohort Distinction'
          ? 'RNC-DIST'
          : 'RNC-CERT';
    const customCode = cleanString(req.body?.verificationCode, 40).toUpperCase();
    const verificationCode =
      customCode && /^[A-Z0-9-]+$/.test(customCode)
        ? customCode
        : `${prefix}-${issuedDate.slice(0, 4)}-${101 + db.credentials.length + Math.floor(Math.random() * 800)}`;

    if (db.credentials.some((c) => c.verificationCode.toUpperCase() === verificationCode)) {
      res.status(409).json({ error: 'A credential with this verification code already exists.' });
      return;
    }

    const record = {
      id: generateId('cred'),
      verificationCode,
      holderName,
      credentialType,
      track,
      cohort,
      mode,
      mentorName,
      issuedDate,
      status: 'Verified' as const,
      achievementSummary,
      updatedAt: new Date().toISOString(),
    };
    db.credentials.unshift(record);
    saveDb(db);
    res.status(201).json(record);
  });

  app.patch('/api/credentials/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const cred = db.credentials.find((c) => c.id === req.params.id);
    if (!cred) {
      res.status(404).json({ error: 'Credential not found.' });
      return;
    }
    if (['Verified', 'Revoked'].includes(req.body?.status)) cred.status = req.body.status;
    if (req.body?.holderName !== undefined) cred.holderName = cleanString(req.body.holderName, 100) || cred.holderName;
    if (req.body?.track !== undefined) cred.track = cleanString(req.body.track, 100) || cred.track;
    if (req.body?.cohort !== undefined) cred.cohort = cleanString(req.body.cohort, 80) || cred.cohort;
    if (req.body?.achievementSummary !== undefined) {
      cred.achievementSummary = cleanString(req.body.achievementSummary, 500) || cred.achievementSummary;
    }
    cred.updatedAt = new Date().toISOString();
    saveDb(db);
    res.json(cred);
  });

  app.delete('/api/credentials/:id', requireAuth, requireAdmin, (req, res) => {
    const db = loadDb();
    const idx = db.credentials.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Credential not found.' });
      return;
    }
    db.credentials.splice(idx, 1);
    saveDb(db);
    res.json({ ok: true });
  });

  // Unknown API route handler
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Vite dev middleware or production static assets
  const distDir = path.resolve(process.cwd(), 'dist');
  if (!IS_PROD && !fs.existsSync(path.join(distDir, 'index.html'))) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (IS_PROD) {
    app.use(express.static(distDir));
    app.use((_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ReadyNestCorp server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
