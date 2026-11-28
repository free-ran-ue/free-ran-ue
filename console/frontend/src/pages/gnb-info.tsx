import { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import styles from './css/gnb-info.module.css'
import { useGnb } from '../context/gnbContext'
import Button from '../components/button/button'
import Sidebar from '../components/sidebar/sidebar'
import Switch from '../components/switch/switch'
import { gnbApi } from '../apiCfg'
import { useNotifications } from '../hooks/useNotifications'
import ErrorBox from '../components/errorBox/errorBox'
import SuccessBox from '../components/successBox/successBox'
import TargetGnbModal from '../components/gnb/target-gnb-modal'
import type { GnbWithConnection } from '../context/gnbContext'

export default function GnbInfo() {
  const { gnbId } = useParams()
  const navigate = useNavigate()
  const { gnbList, updateUeNrdcIndicator, addGnb, setGnbStatus } = useGnb()
  const { successes, errors, addSuccess, addError, removeNotification } = useNotifications()

  const gnb = gnbList.find(gnb => gnb.gnbInfo?.gnbId === gnbId)
  const [handoverImsi, setHandoverImsi] = useState<string | null>(null)
  const [handoverSubmitting, setHandoverSubmitting] = useState(false)
  const [nrdcImsi, setNrdcImsi] = useState<string | null>(null)
  const [nrdcSubmitting, setNrdcSubmitting] = useState(false)

  const authOptions = () => ({
    headers: {
      'Authorization': localStorage.getItem('token')
    }
  })

  const handleApiError = (error: any, fallback: string) => {
    addError(error.response?.data?.message || fallback)
    if (error.response?.status === 401) {
      setTimeout(() => {
        navigate('/login')
      }, 2000)
    }
  }

  // getXnDialTarget returns the Xn listen address of the target gNB, which the source gNB dials.
  const getXnDialTarget = async (target: GnbWithConnection) => {
    const response = await gnbApi.apiConsoleGnbXnPost({
      ip: target.connection?.ip || '',
      port: target.connection?.port || 0
    }, authOptions())
    const xn = response.data.xnInterface
    if (!xn?.enable || !xn.listenIp || !xn.listenPort) {
      throw new Error(`Xn interface is not enabled on gNB ${target.gnbInfo?.gnbName}`)
    }
    return { xnDialIp: xn.listenIp, xnDialPort: xn.listenPort }
  }

  const updateGnb = async () => {
    for (const gnb of gnbList) {
      try {
        const result = await gnbApi.apiConsoleGnbInfoPost({
          ip: gnb.connection?.ip || '',
          port: gnb.connection?.port || 0
        }, {
          headers: {
            'Authorization': localStorage.getItem('token')
          }
        })
        addGnb(result.data, gnb.connection || { ip: '', port: 0 })
      } catch (error: any) {
        addError("gNB " + gnb.gnbInfo?.gnbName + " update failed: " + error.response?.data?.message)
        if (error.response?.status === 401) {
          setTimeout(() => {
            navigate('/login')
          }, 2000)
          return
        } else {
          setGnbStatus(gnb.gnbInfo?.gnbId || '', 'offline')
        }
      }
    }
  }

  const openHandover = (imsi: string) => {
    updateGnb()
    setHandoverImsi(imsi)
  }

  const handleHandover = async (source: GnbWithConnection, imsi: string, target: GnbWithConnection) => {
    setHandoverSubmitting(true)
    try {
      const xnDialTarget = await getXnDialTarget(target)
      const response = await gnbApi.apiConsoleGnbUeHandoverTargetPost({
        ip: source.connection?.ip || '',
        port: source.connection?.port || 0,
        imsi: imsi,
        ...xnDialTarget
      }, authOptions())

      addSuccess(response.data.message || `UE ${imsi} handed over to ${target.gnbInfo?.gnbName}`)
      setHandoverImsi(null)
    } catch (error: any) {
      handleApiError(error, error.message || `Failed to hand over UE ${imsi}`)
    } finally {
      setHandoverSubmitting(false)
      updateGnb()
    }
  }

  // NRDC on: the secondary gNB chosen in the modal is passed as the Xn dial target
  const handleNrdcActivate = async (source: GnbWithConnection, imsi: string, secondary: GnbWithConnection) => {
    setNrdcSubmitting(true)
    try {
      const xnDialTarget = await getXnDialTarget(secondary)
      const response = await gnbApi.apiConsoleGnbUeNrdcTargetPost({
        ip: source.connection?.ip || '',
        port: source.connection?.port || 0,
        imsi: imsi,
        ...xnDialTarget
      }, authOptions())

      updateUeNrdcIndicator(source.gnbInfo?.gnbId || '', imsi, true)
      addSuccess(response.data.message || `UE ${imsi} DC activated with ${secondary.gnbInfo?.gnbName}`)
      setNrdcImsi(null)
    } catch (error: any) {
      handleApiError(error, error.message || `Failed to activate DC of UE ${imsi}`)
    } finally {
      setNrdcSubmitting(false)
      updateGnb()
    }
  }

  // NRDC off: the source gNB releases the secondary gNB bound to the UE, no target is needed
  const handleNrdcDeactivate = async (source: GnbWithConnection, imsi: string) => {
    try {
      const response = await gnbApi.apiConsoleGnbUeNrdcPost({
        ip: source.connection?.ip || '',
        port: source.connection?.port || 0,
        imsi: imsi
      }, authOptions())

      updateUeNrdcIndicator(source.gnbInfo?.gnbId || '', imsi, false)
      addSuccess(response.data.message || `UE ${imsi} DC deactivated`)
    } catch (error: any) {
      handleApiError(error, `Failed to deactivate DC of UE ${imsi}`)
    } finally {
      updateGnb()
    }
  }

  const openNrdc = (imsi: string) => {
    updateGnb()
    setNrdcImsi(imsi)
  }

  if (!gnb) {
    return (
      <div className={styles.container}>
        <Sidebar />
        <div className={styles.content}>
          <div className={styles.header}>
            <Button variant="secondary" onClick={() => navigate('/gnb')}>
              Back to List
            </Button>
          </div>
          <div className={styles.error}>
            gNB not found
          </div>
        </div>
      </div>
    )
  }

  return (
    <>
      <SuccessBox
        successes={successes}
        onClose={removeNotification}
        duration={5000}
      />
      <ErrorBox 
        errors={errors}
        onClose={removeNotification}
        duration={5000}
      />
      <TargetGnbModal
        isOpen={handoverImsi !== null}
        onClose={() => { if (!handoverSubmitting) setHandoverImsi(null) }}
        title="Xn Handover"
        sourceLabel="Source gNB"
        targetLabel="Target gNB"
        submitLabel="Handover"
        submittingLabel="Handing over..."
        hint="Any online gNB with Xn enabled can be selected. The UE must be in single connection."
        sourceGnb={gnb}
        imsi={handoverImsi || ''}
        submitting={handoverSubmitting}
        onSubmit={target => handleHandover(gnb, handoverImsi!, target)}
      />
      <TargetGnbModal
        isOpen={nrdcImsi !== null}
        onClose={() => { if (!nrdcSubmitting) setNrdcImsi(null) }}
        title="Dual Connectivity"
        sourceLabel="Master gNB"
        targetLabel="Secondary gNB"
        submitLabel="Activate DC"
        submittingLabel="Activating..."
        hint="Select the gNB that the UE's nrdc.dcRanDataPlane points to, the UE connects its secondary data plane there."
        sourceGnb={gnb}
        imsi={nrdcImsi || ''}
        submitting={nrdcSubmitting}
        onSubmit={secondary => handleNrdcActivate(gnb, nrdcImsi!, secondary)}
      />
      <div className={styles.container}>
        <Sidebar />
        <div className={styles.content}>
          <div className={styles.header}>
            <Button variant="secondary" onClick={() => navigate('/gnb')}>
              Back to List
            </Button>
          </div>

          <div className={styles.infoCard}>
            <h2 className={styles.title}>gNB Information</h2>
            
            <div className={styles.infoGroup}>
              <label>gNB ID</label>
              <div>{gnb.gnbInfo?.gnbId}</div>
            </div>

            <div className={styles.infoGroup}>
              <label>gNB Name</label>
              <div>{gnb.gnbInfo?.gnbName}</div>
            </div>

            <div className={styles.infoGroup}>
              <label>PLMN ID</label>
              <div>{gnb.gnbInfo?.plmnId}</div>
            </div>

            <div className={styles.infoGroup}>
              <label>SNSSAI</label>
              <div>
                <div>SST: {gnb.gnbInfo?.snssai?.sst || 'N/A'}</div>
                <div>SD: {gnb.gnbInfo?.snssai?.sd || 'N/A'}</div>
              </div>
            </div>
          </div>

          <div className={styles.infoCard}>
            <h2 className={styles.title}>RAN UE List</h2>
            <div className={styles.ueList}>
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th>No.</th>
                    <th>UE</th>
                    <th>DC-status</th>
                    <th>Handover</th>
                  </tr>
                </thead>
                <tbody>
                  {gnb.gnbInfo?.ranUeList?.map((ue, index) => (
                    <tr key={ue.imsi}>
                      <td>{index + 1}</td>
                      <td>{ue.imsi}</td>
                      <td>
                        <Switch
                          checked={ue.nrdcIndicator || false}
                          onChange={() => {
                            if (ue.nrdcIndicator) {
                              handleNrdcDeactivate(gnb, ue.imsi!)
                            } else {
                              openNrdc(ue.imsi!)
                            }
                          }}
                        />
                      </td>
                      <td>
                        <Button
                          variant="secondary"
                          disabled={ue.nrdcIndicator || false}
                          title={ue.nrdcIndicator ? 'Only single connection UE can be handed over, turn off DC first' : 'Hand over this UE to another gNB'}
                          onClick={() => openHandover(ue.imsi!)}
                        >
                          Handover
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className={styles.infoCard}>
            <h2 className={styles.title}>XN UE List</h2>
            <div className={styles.ueList}>
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th>No.</th>
                    <th>UE</th>
                  </tr>
                </thead>
                <tbody>
                  {gnb.gnbInfo?.xnUeList?.map((ue, index) => (
                    <tr key={ue.imsi}>
                      <td>{index + 1}</td>
                      <td>{ue.imsi}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </>
  )
}
