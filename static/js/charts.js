/*
  GeoThreatLens∞ - AI-powered vendor risk intelligence
  Copyright (c) 2026 George Eghaghe
  MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

  charts.js: Chart.js setup for monitoring and prediction panels
*/

Chart.defaults.color = '#93a2c3';
Chart.defaults.font.family = '"Segoe UI", system-ui, sans-serif';
Chart.defaults.borderColor = 'rgba(148,170,220,0.12)';

function baseOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: 'index', intersect: false },
    plugins: {
      legend: { labels: { boxWidth: 14, usePointStyle: true } },
      tooltip: { backgroundColor: '#0b1226', borderColor: 'rgba(56,189,248,.4)', borderWidth: 1, padding: 10 }
    },
    scales: {
      y: { min: 0, max: 100, ticks: { stepSize: 20 } },
      x: { grid: { display: false }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 7 } }
    }
  };
}

var chartLocale = 'en-GB';
function shortDate(iso) {
  var d = new Date(iso + 'T00:00:00');
  return d.toLocaleDateString(chartLocale, { day: 'numeric', month: 'short' });
}

function historyChart(id, history, labels, locale) {
  labels = labels || { score: 'Risk score' };
  if (locale) chartLocale = locale;
  var ctx = document.getElementById(id).getContext('2d');
  var fill = ctx.createLinearGradient(0, 0, 0, 280);
  fill.addColorStop(0, 'rgba(56,189,248,.30)');
  fill.addColorStop(1, 'rgba(56,189,248,0)');
  new Chart(ctx, {
    type: 'line',
    data: {
      labels: history.map(function (h) { return shortDate(h.date); }),
      datasets: [{
        label: labels.score,
        data: history.map(function (h) { return h.score; }),
        borderColor: '#38bdf8', backgroundColor: fill, fill: true,
        tension: .35, borderWidth: 2.5, pointRadius: 3, pointBackgroundColor: '#38bdf8'
      }]
    },
    options: baseOptions()
  });
}

function predictionChart(id, history, forecast, labels, locale) {
  labels = labels || { history: 'History', predicted: 'Predicted' };
  if (locale) chartLocale = locale;
  var labels = history.map(function (h) { return shortDate(h.date); })
    .concat(forecast.slice(1).map(function (p) { return shortDate(p.date); }));
  var pad = new Array(history.length - 1).fill(null);
  new Chart(document.getElementById(id), {
    type: 'line',
    data: {
      labels: labels,
      datasets: [
        {
          label: labels.history,
          data: history.map(function (h) { return h.score; }),
          borderColor: '#3b82f6', backgroundColor: '#3b82f6',
          tension: .35, borderWidth: 2.5, pointRadius: 3
        },
        {
          label: labels.predicted,
          data: pad.concat(forecast.map(function (p) { return p.score; })),
          borderColor: '#ef4444', backgroundColor: '#ef4444', borderDash: [6, 6],
          tension: .2, borderWidth: 2.5, pointRadius: 3, pointStyle: 'circle'
        }
      ]
    },
    options: baseOptions()
  });
}
