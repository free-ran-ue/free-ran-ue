import { useState } from 'react'
import Modal from '../modal/modal'
import styles from './gnb-modal.module.css'
import { gnbApi } from '../../apiCfg'
import { useGnb } from '../../context/gnbContext'
import { useNotifications } from '../../hooks/useNotifications'
import { authOptions, useApiErrorHandler } from '../../hooks/useGnbApi'
import { Field, TextInput } from '../ui/ui'
import { IconTower } from '../icons/icons'

interface AddGnbModalProps {
  isOpen: boolean
  onClose: () => void
}

export default function AddGnbModal({ isOpen, onClose }: AddGnbModalProps) {
  const { addSuccess, addError } = useNotifications()
  const handleApiError = useApiErrorHandler()
  const { addGnb } = useGnb()
  const [formData, setFormData] = useState({ ip: '', port: '' })
  const [submitting, setSubmitting] = useState(false)

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { name, value } = e.target
    setFormData(prev => ({ ...prev, [name]: value }))
  }

  const handleSubmit = async () => {
    if (!formData.ip || !formData.port) {
      addError('Please fill in all fields')
      return
    }

    const portNumber = parseInt(formData.port)
    if (isNaN(portNumber) || portNumber < 1 || portNumber > 65535) {
      addError('Invalid port number')
      return
    }

    setSubmitting(true)
    try {
      const result = await gnbApi.apiConsoleGnbInfoPost({ ip: formData.ip, port: portNumber }, authOptions())

      const { exists } = addGnb(result.data, { ip: formData.ip, port: portNumber })
      if (exists) {
        addError('gNB already exists, information updated')
      } else {
        addSuccess('gNB added successfully')
      }

      setFormData({ ip: '', port: '' })
      onClose()
    } catch (error: any) {
      handleApiError(error, 'Failed to add gNB')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal
      isOpen={isOpen}
      onClose={() => { if (!submitting) onClose() }}
      title="Add gNB"
      subtitle="Register a running gNB by its console API address."
      icon={<IconTower size={20} />}
      onSubmit={handleSubmit}
      submitLabel="Add gNB"
      submitting={submitting}
    >
      <div className={styles.addressRow}>
        <Field label="IP address" htmlFor="ip">
          <TextInput
            id="ip"
            name="ip"
            type="text"
            className="mono"
            value={formData.ip}
            onChange={handleChange}
            placeholder="10.0.1.2"
            autoFocus
          />
        </Field>
        <span className={styles.colon}>:</span>
        <Field label="Port" htmlFor="port">
          <TextInput
            id="port"
            name="port"
            type="text"
            inputMode="numeric"
            className="mono"
            value={formData.port}
            onChange={handleChange}
            placeholder="40104"
          />
        </Field>
      </div>
      <p className={styles.hint}>
        Use the <code>api</code> IP and port from the gNB config, not its N2/N3 addresses.
      </p>
    </Modal>
  )
}
