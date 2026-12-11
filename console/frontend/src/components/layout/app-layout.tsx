import { Outlet } from 'react-router-dom'
import styles from './app-layout.module.css'
import Sidebar from '../sidebar/sidebar'
import SignalBackdrop from '../backdrop/signal-backdrop'

export default function AppLayout() {
  return (
    <div className={styles.shell}>
      <Sidebar />
      <main className={styles.main}>
        <SignalBackdrop />
        <div className={styles.content}>
          <Outlet />
        </div>
      </main>
    </div>
  )
}
