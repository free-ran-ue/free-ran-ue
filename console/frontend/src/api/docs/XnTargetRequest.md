# XnTargetRequest


## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**ip** | **string** | Source gNB API IP | [default to undefined]
**port** | **number** | Source gNB API port | [default to undefined]
**imsi** | **string** |  | [default to undefined]
**xnDialIp** | **string** | Xn address the source gNB dials, the target gNB\&#39;s Xn listen IP | [default to undefined]
**xnDialPort** | **number** | Xn port the source gNB dials, the target gNB\&#39;s Xn listen port | [default to undefined]

## Example

```typescript
import { XnTargetRequest } from './api';

const instance: XnTargetRequest = {
    ip,
    port,
    imsi,
    xnDialIp,
    xnDialPort,
};
```

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)
