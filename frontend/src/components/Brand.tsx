import { LOGO_URL, brand } from '../lib/brand'

/** The product mark from the brand folder (branding/brand.local, else brand.example). */
export function BrandMark({ size = 30 }: { size?: number }) {
  return <img src={LOGO_URL} width={size} height={size} alt="" aria-hidden="true"
              style={{ display: 'block', borderRadius: size * 0.25 }} title={brand().name} />
}
