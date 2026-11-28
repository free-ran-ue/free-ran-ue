import { Routes, Route, Navigate } from 'react-router-dom'
import Login from './pages/login'
import NotFound from './pages/not-found'
import Dashboard from './pages/dashboard'
import Gnb from './pages/gnb'
import GnbInfo from './pages/gnb-info'
import Ue from './pages/ue'
import AppLayout from './components/layout/app-layout'

export default function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/login" replace />} />
      <Route path="/login" element={<Login />} />

      <Route element={<AppLayout />}>
        <Route path="dashboard" element={<Dashboard />} />
        <Route path="gnb" element={<Gnb />} />
        <Route path="gnb/:gnbId" element={<GnbInfo />} />
        <Route path="ue" element={<Ue />} />
      </Route>

      <Route path="/404" element={<NotFound />} />
      <Route path="*" element={<Navigate to="/404" replace />} />
    </Routes>
  )
}
