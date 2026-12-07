import {
  IconActivity, IconAdjustments, IconArrowsExchange, IconFile, IconFolder,
  IconHistory, IconKey, IconLayoutDashboard, IconTerminal2,
  type TablerIcon,
} from '@tabler/icons-react';
import { lazy, type ComponentType } from 'react';

const AgyPage = lazy(() => import('../pages/AgyPage').then(module => ({ default: module.AgyPage })));
const SettingsPage = lazy(() => import('../pages/SettingsPage').then(module => ({ default: module.SettingsPage })));

export const adminHome = '/admin';
export const settingsPath = '/admin/settings';
export const authRoutes = { login: '/admin/login', setup: '/admin/setup' } as const;

export interface AdminDestination {
  path: string;
  label: string;
  icon: TablerIcon;
  page?: ComponentType;
}

export const navigation: { label: string; destinations: AdminDestination[] }[] = [
  { label: '运行', destinations: [
    { path: adminHome, label: '总览', icon: IconLayoutDashboard },
    { path: '/admin/requests', label: '请求记录', icon: IconHistory },
    { path: '/admin/tasks', label: '任务', icon: IconActivity },
  ] },
  { label: '资源', destinations: [
    { path: '/admin/keys', label: 'API Key', icon: IconKey },
    { path: '/admin/models', label: '模型映射', icon: IconArrowsExchange },
    { path: '/admin/workspaces', label: '工作目录', icon: IconFolder },
    { path: '/admin/files', label: '文件', icon: IconFile },
  ] },
  { label: '系统', destinations: [
    { path: '/admin/agy', label: 'agy 管理', icon: IconTerminal2, page: AgyPage },
    { path: settingsPath, label: '系统设置', icon: IconAdjustments, page: SettingsPage },
  ] },
];
