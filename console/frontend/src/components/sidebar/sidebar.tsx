import { NavLink, useNavigate } from 'react-router-dom'
import styles from './sidebar.module.css'
import { consoleApi } from '../../apiCfg'
import { useGnb } from '../../context/gnbContext'
import { useUe } from '../../context/ueContext'
import { IconDashboard, IconLogout, IconPhone, IconTower } from '../icons/icons'

export default function Sidebar() {
  const navigate = useNavigate()
  const { gnbList } = useGnb()
  const { totalRanUes, totalXnUes } = useUe()
  const onlineGnbs = gnbList.filter(gnb => gnb.status === 'online').length

  const navItems = [
    { path: '/dashboard', label: 'Dashboard', icon: <IconDashboard />, badge: undefined },
    { path: '/gnb', label: 'gNB', icon: <IconTower />, badge: gnbList.length },
    { path: '/ue', label: 'UE', icon: <IconPhone />, badge: totalRanUes + totalXnUes },
  ]

  const handleLogout = async () => {
    try {
      await consoleApi.apiConsoleLogoutDelete()
    } finally {
      localStorage.removeItem('token')
      localStorage.removeItem('gnbList')
      navigate('/login')
    }
  }

  return (
    <aside className={styles.sidebar}>
      <div className={styles.brand}>
        <img src="/free-ran-ue-favicon.png" alt="" className={styles.logo} />
        <div>
          <div className={styles.name}>free-ran-ue</div>
          <div className={styles.tagline}>RAN console</div>
        </div>
      </div>

      <nav className={styles.nav}>
        <div className={styles.section}>Control</div>
        {navItems.map(item => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) => `${styles.navItem} ${isActive ? styles.active : ''}`}
          >
            <span className={styles.navIcon}>{item.icon}</span>
            <span className={styles.navLabel}>{item.label}</span>
            {item.badge !== undefined && item.badge > 0 && <span className={styles.badge}>{item.badge}</span>}
          </NavLink>
        ))}
      </nav>

      <div className={styles.footer}>
        <div className={styles.signal}>
          <span className={`${styles.bars} ${onlineGnbs > 0 ? styles.barsLive : ''}`}>
            <i /><i /><i /><i />
          </span>
          <div className={styles.signalText}>
            <span>{onlineGnbs}/{gnbList.length} gNB online</span>
            <span className={styles.signalSub}>{totalRanUes} RAN · {totalXnUes} Xn UE</span>
          </div>
        </div>
        <button className={styles.logout} onClick={handleLogout}>
          <IconLogout size={16} />
          <span>Sign out</span>
        </button>
      </div>
    </aside>
  )
}
