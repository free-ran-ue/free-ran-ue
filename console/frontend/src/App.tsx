import AppRoutes from './route'
import Toaster from './components/toast/toaster'
import { GnbProvider } from './context/gnbContext'
import { UeProvider } from './context/ueContext'
import { NotificationProvider } from './context/notificationContext'

export default function App() {
  return (
    <NotificationProvider>
      <GnbProvider>
        <UeProvider>
          <AppRoutes />
          <Toaster />
        </UeProvider>
      </GnbProvider>
    </NotificationProvider>
  )
}
