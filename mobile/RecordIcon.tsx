import React from 'react';
import Svg, { Path, Rect } from 'react-native-svg';

const paths = {
  lock: 'M5 11h14v10H5z M8 11V7a4 4 0 0 1 8 0v4 M12 15v2',
  back: 'M19 12H5m7-7-7 7 7 7',
  next: 'm9 18 6-6-6-6',
  edit: 'm14 5 5 5 M4 20l5-1 11-11a2 2 0 0 0-5-5L4 14z',
  more: 'M12 5h.01 M12 12h.01 M12 19h.01',
  key: 'M15.5 14a5.5 5.5 0 1 0-5.5-5.5c0 .8.2 1.5.5 2.2L3 18v3h4v-3h3v-3l2.1-2.1c1 .7 2.1 1.1 3.4 1.1ZM16 8h.01',
  search: 'M16 16l5 5 M10.5 18a7.5 7.5 0 1 0 0-15 7.5 7.5 0 0 0 0 15Z',
  plus: 'M12 5v14M5 12h14',
  copy: 'M8 8h12v13H8z M16 8V3H3v13h5',
  reveal:
    'M2 12s3-6 10-6 10 6 10 6-3 6-10 6S2 12 2 12Z M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z',
  hide: 'M3 3l18 18 M10 6c7-1 12 6 12 6a14 14 0 0 1-3 3 M15 18C7 20 2 12 2 12a14 14 0 0 1 3-4',
  close: 'm6 6 12 12M18 6 6 18',
};

export type IconName = keyof typeof paths;

export default function RecordIcon({
  name,
  color = '#245033',
  size = 22,
}: {
  name: IconName;
  color?: string;
  size?: number;
}) {
  return (
    <Svg width={size} height={size} viewBox="0 0 24 24" accessible={false}>
      <Path
        d={paths[name]}
        fill="none"
        stroke={color}
        strokeWidth={name === 'more' ? 3 : 1.8}
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </Svg>
  );
}

export function VaultShield({ size = 27 }: { size?: number }) {
  const color = '#256830';
  return (
    <Svg
      width={size}
      height={(size * 54) / 48}
      viewBox="0 0 48 54"
      fill="none"
      accessible={false}
    >
      <Path
        d="M24 3C30 7 36 9 44 10v17c0 11-8 19-20 24C12 46 4 38 4 27V10c8-1 14-3 20-7Z"
        stroke={color}
        strokeWidth={4}
      />
      <Rect x={16} y={23} width={16} height={15} rx={3} fill={color} />
      <Path d="M19 23v-4a5 5 0 0 1 10 0v4" stroke={color} strokeWidth={3} />
    </Svg>
  );
}
